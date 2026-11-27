<?php
/**
 * Plugin Name: SOLIS sign-in
 * Description: Signs people in to WordPress from the shared solis_session cookie and takes their WordPress roles from solis-identity's app_roles. WordPress's own password logins are switched off, except for break-glass accounts.
 * Version:     1.0.0
 *
 * Drop into wp-content/mu-plugins/ (a must-use plugin cannot be switched off
 * from the dashboard). Configure in wp-config.php:
 *
 *   define('SOLIS_IDENTITY_BASE', 'https://ident.example.org'); // required
 *   define('SOLIS_MOUNTPOINT',    '_');                         // if mounted under a path
 *   define('SOLIS_TENANT',        'members');                   // workspace, required
 *   define('SOLIS_APP',           'wordpress');                 // application slug
 *   define('SOLIS_SESSION_SRC',   '/srv/solis-session-php/src'); // unless Composer autoloads it
 *   define('SOLIS_BREAKGLASS',    'admin');                     // logins that keep their password
 *   define('SOLIS_LOGIN_PAGES',   'login');                     // slugs of pages that go to identity ('' for none)
 *
 * WordPress must be served under the domain the solis_session cookie is set
 * for (identity's cookie_domain), or the cookie never arrives.
 *
 * Roles: solis app role → WordPress role, the highest one becoming the
 * primary role and `member` kept beside it, so a person holding member+editor
 * is an editor who still passes a member-area check. Override with
 * SOLIS_ROLE_MAP (an array, highest first); a WordPress role it names that does
 * not exist yet is created with `read` only. Only the mapped roles are managed;
 * any other role a plugin gave the account is left alone.
 *
 * WP-CLI:
 *   wp solis export > wp-users.csv           email,name,roles — for bin/wordpress_roles
 *   wp solis lockdown [--scramble-passwords] end every WordPress session but break-glass
 *   wp solis doctor [--token=<jwt>]          check the configuration, or one session
 *
 * Setup and the identity side: solis-identity docs/wordpress.md.
 */

defined('ABSPATH') || exit;

// A configuration mistake must not take the whole site down: say so in the
// error log and stay out of the way. The usual one is defining the constants
// below the require of wp-settings.php — plugins load inside that require, so
// they are not set yet (WP-CLI reads wp-config.php differently and sees them).
$solis_missing = array_filter(['SOLIS_IDENTITY_BASE', 'SOLIS_TENANT'], fn ($c) => !defined($c) || constant($c) === '');
if ($solis_missing) {
    error_log('solis-sso: not active, ' . implode(' and ', $solis_missing) . ' not defined when plugins load; '
        . "define them in wp-config.php above \"That's all, stop editing!\"");
    return;
}
if (!class_exists(\Solis\Session\Session::class)) {
    $solis_src = rtrim(defined('SOLIS_SESSION_SRC') ? SOLIS_SESSION_SRC : __DIR__ . '/solis-session-php/src', '/');
    if (!is_readable($solis_src . '/Session.php')) {
        error_log("solis-sso: not active, solis-session-php not found at {$solis_src} (SOLIS_SESSION_SRC)");
        return;
    }
    foreach (['Exception', 'Jwks', 'Jwt', 'Claims', 'Session'] as $solis_file) {
        require_once $solis_src . '/' . $solis_file . '.php';
    }
}

const SOLIS_SSO_META = 'solis_sub';

/** solis app role => WordPress role, highest first. */
function solis_sso_role_map(): array
{
    return defined('SOLIS_ROLE_MAP') ? SOLIS_ROLE_MAP : [
        'editor'      => 'editor',
        'author'      => 'author',
        'contributor' => 'contributor',
        'member'      => 'member',
    ];
}

function solis_sso_app(): string
{
    return defined('SOLIS_APP') ? SOLIS_APP : 'wordpress';
}

function solis_sso_session(): \Solis\Session\Session
{
    static $session = null;
    return $session ??= \Solis\Session\Session::fromIdentityBase(SOLIS_IDENTITY_BASE, [
        'mountpoint'   => defined('SOLIS_MOUNTPOINT') ? SOLIS_MOUNTPOINT : '',
        // Requires `aud` to name this application: a session with no role on
        // it is no session here.
        'service_name' => solis_sso_app(),
        'cache_dir'    => get_temp_dir(),
    ]);
}

function solis_sso_identity_url(string $path): string
{
    $mp = trim(defined('SOLIS_MOUNTPOINT') ? SOLIS_MOUNTPOINT : '', '/');
    return rtrim(SOLIS_IDENTITY_BASE, '/') . ($mp === '' ? '' : '/' . $mp)
        . '/' . rawurlencode(SOLIS_TENANT) . '/' . rawurlencode(solis_sso_app()) . $path;
}

function solis_sso_is_breakglass($user): bool
{
    if (!$user instanceof WP_User || !$user->exists() || !defined('SOLIS_BREAKGLASS')) {
        return false;
    }
    $logins = array_filter(array_map('trim', explode(',', (string) SOLIS_BREAKGLASS)));
    return in_array($user->user_login, $logins, true);
}

/** The WordPress roles a set of solis app roles grants, primary first. */
function solis_sso_wp_roles(array $app_roles): array
{
    $roles = [];
    foreach (solis_sso_role_map() as $solis => $wp) {
        if (in_array($solis, $app_roles, true)) {
            $roles[] = $wp;
        }
    }
    return array_values(array_unique($roles));
}

// ── The request ──────────────────────────────────────────────────────────────

// Every WordPress role in the map must exist: WordPress ignores a role it does
// not know, which leaves the account signed in with nothing. An existing role
// is left as it is, so one made beforehand keeps its name and capabilities.
add_action('init', function (): void {
    foreach (array_unique(solis_sso_role_map()) as $role) {
        if (!get_role($role)) {
            add_role($role, ucwords(str_replace(['_', '-'], ' ', $role)), ['read' => true]);
        }
    }
}, 0);

add_action('init', 'solis_sso_sync', 1);

/**
 * Makes WordPress's signed-in user agree with the solis session on every
 * request: signs the account in, keeps its roles in step, and signs out a
 * WordPress session the solis session no longer backs.
 */
function solis_sso_sync(): void
{
    if (wp_doing_cron() || (defined('WP_CLI') && WP_CLI)) {
        return;
    }
    $current = wp_get_current_user();
    if (solis_sso_is_breakglass($current)) {
        return;
    }

    $claims = solis_sso_session()->authenticate();
    $roles  = $claims ? solis_sso_wp_roles($claims->appRoles(solis_sso_app())) : [];
    // The session must look through this site's workspace: app_roles are a
    // property of one membership.
    if ($claims === null || $claims->tenant() !== SOLIS_TENANT || $roles === []) {
        solis_sso_note_problem(solis_sso_session_problem($_COOKIE[\Solis\Session\Session::COOKIE_NAME] ?? null));
        solis_sso_sign_out($current);
        return;
    }

    $user = ($current->exists() && get_user_meta($current->ID, SOLIS_SSO_META, true) === $claims->subject())
        ? $current
        : solis_sso_account_for($claims);
    if ($user === null) {
        solis_sso_note_problem('Your address ' . $claims->email() . ' belongs to a WordPress account that is not '
            . 'linked automatically (an administrator, or one linked to another account). Ask a site administrator.');
        solis_sso_sign_out($current);
        return;
    }

    solis_sso_apply_roles($user, $roles);
    solis_sso_apply_profile($user, $claims);

    if ($current->ID !== $user->ID) {
        wp_set_current_user($user->ID);
        // auth_redirect() in wp-admin reads $_COOKIE, not the header just sent,
        // so the first admin page would otherwise bounce to the login once.
        $mirror = function ($cookie, $expire, $expiration, $user_id, $scheme): void {
            $_COOKIE[$scheme === 'secure_auth' ? SECURE_AUTH_COOKIE : AUTH_COOKIE] = $cookie;
        };
        $mirror_li = function ($cookie): void {
            $_COOKIE[LOGGED_IN_COOKIE] = $cookie;
        };
        add_action('set_auth_cookie', $mirror, 10, 5);
        add_action('set_logged_in_cookie', $mirror_li, 10, 1);
        wp_set_auth_cookie($user->ID, false, is_ssl());
        remove_action('set_auth_cookie', $mirror, 10);
        remove_action('set_logged_in_cookie', $mirror_li, 10);
    }
}

function solis_sso_note_problem(?string $problem): void
{
    if ($problem !== null) {
        $GLOBALS['solis_sso_problem'] = $problem;
        error_log('solis-sso: ' . $problem);
    }
}

/**
 * Why a solis_session cookie cannot sign this browser in to WordPress, or null
 * when there is no cookie or a fresh sign-in at identity would fix it (an
 * expired or re-keyed token). Verified without the audience check, so that a
 * session lacking this application can say so.
 */
function solis_sso_session_problem(?string $token): ?string
{
    if ($token === null || $token === '') {
        return null;
    }
    $url = rtrim(SOLIS_IDENTITY_BASE, '/')
        . (trim(defined('SOLIS_MOUNTPOINT') ? SOLIS_MOUNTPOINT : '', '/') === '' ? '' : '/' . trim(SOLIS_MOUNTPOINT, '/'))
        . '/.well-known/jwks.json';
    try {
        $jwks   = new \Solis\Session\Jwks($url, 3600, get_temp_dir() . 'solis_jwks_' . md5($url) . '.json');
        $claims = new \Solis\Session\Claims(\Solis\Session\Jwt::verify($token, $jwks, 60));
    } catch (\Solis\Session\Exception $e) {
        if (str_contains($e->getMessage(), 'JWKS') && !str_contains($e->getMessage(), 'kid')) {
            return "WordPress cannot fetch identity's signing keys from {$url}: " . $e->getMessage()
                . '. The WordPress server must be able to reach that address.';
        }
        return null;
    }
    $who = $claims->email() ?: $claims->subject();
    if ($claims->tenant() !== SOLIS_TENANT) {
        return "You ({$who}) are signed in through the workspace '{$claims->tenant()}'; "
            . "this site signs in through '" . SOLIS_TENANT . "'.";
    }
    $held = $claims->appRoles(solis_sso_app());
    if (solis_sso_wp_roles($held) === []) {
        return "Your account ({$who}) has no role on this site (application '" . solis_sso_app() . "' in '"
            . SOLIS_TENANT . "'" . ($held ? ', only: ' . implode(', ', $held) : '') . ').';
    }
    return null;
}

/**
 * Ends a WordPress session the solis session does not back. The cookies go
 * from $_COOKIE as well: auth_redirect() reads them there, and would answer
 * 403 instead of sending the person to sign in.
 */
function solis_sso_sign_out(WP_User $current): void
{
    if (!$current->exists()) {
        return;
    }
    wp_clear_auth_cookie();
    unset($_COOKIE[AUTH_COOKIE], $_COOKIE[SECURE_AUTH_COOKIE], $_COOKIE[LOGGED_IN_COOKIE]);
    wp_set_current_user(0);
}

/**
 * The WordPress account for a solis account: the one linked to its `sub`,
 * else an existing account holding its address (linked now — this is how the
 * site's existing users keep their posts), else a new one.
 */
function solis_sso_account_for(\Solis\Session\Claims $claims): ?WP_User
{
    $sub = $claims->subject();
    // blog_id 0: on a multisite network accounts are network-wide, and the
    // default would search only the members of the current site.
    $linked = get_users(['blog_id' => 0, 'meta_key' => SOLIS_SSO_META, 'meta_value' => $sub, 'number' => 1]);
    if ($linked) {
        return $linked[0];
    }

    $email = strtolower($claims->email());
    if ($email !== '' && ($existing = get_user_by('email', $email))) {
        $other = get_user_meta($existing->ID, SOLIS_SSO_META, true);
        if ($other === $sub) {
            return $existing;
        }
        if ($other !== '') {
            error_log("solis-sso: {$email} is linked to another solis account; not signing {$sub} in");
            return null;
        }
        // An administrator's account is not taken over by an address alone;
        // link it by hand: wp user meta update <login> solis_sub <sub>.
        if (user_can($existing, 'manage_options') || is_super_admin($existing->ID) || solis_sso_is_breakglass($existing)) {
            error_log("solis-sso: {$email} is a WordPress administrator; link it by hand to sign {$sub} in");
            return null;
        }
        update_user_meta($existing->ID, SOLIS_SSO_META, $sub);
        return $existing;
    }

    $base  = sanitize_user($email !== '' ? strstr($email, '@', true) : ($claims->name() ?: 'member'), true) ?: 'member';
    $login = $base;
    for ($i = 2; username_exists($login); $i++) {
        $login = $base . $i;
    }
    $id = wp_insert_user([
        'user_login'   => $login,
        'user_email'   => $email,
        'display_name' => $claims->name() ?: $login,
        'user_pass'    => wp_generate_password(40, true, true),
        'role'         => '',
    ]);
    if (is_wp_error($id)) {
        error_log('solis-sso: could not create an account for ' . $sub . ': ' . $id->get_error_message());
        return null;
    }
    update_user_meta($id, SOLIS_SSO_META, $sub);
    return get_user_by('id', $id);
}

function solis_sso_apply_roles(WP_User $user, array $roles): void
{
    $managed = array_values(solis_sso_role_map());
    $managed[] = 'subscriber'; // what the account had before the switch
    $held = array_values(array_intersect($user->roles, $managed));
    sort($held);
    $want = $roles;
    sort($want);
    if ($held === $want) {
        return;
    }
    foreach ($held as $role) {
        $user->remove_role($role);
    }
    foreach ($roles as $role) {
        $user->add_role($role);
    }
}

/** Address and display name follow identity; WordPress does not own them now. */
function solis_sso_apply_profile(WP_User $user, \Solis\Session\Claims $claims): void
{
    $update = [];
    $email  = strtolower($claims->email());
    if ($email !== '' && strtolower($user->user_email) !== $email && !email_exists($email)) {
        $update['user_email'] = $email;
    }
    if ($claims->name() !== '' && $user->display_name !== $claims->name()) {
        $update['display_name'] = $claims->name();
    }
    if ($update) {
        add_filter('send_email_change_email', '__return_false');
        wp_update_user(['ID' => $user->ID] + $update);
        remove_filter('send_email_change_email', '__return_false');
    }
}

// ── WordPress's own logins, switched off ────────────────────────────────────

// wp_login_url() keeps pointing at wp-login.php: the redirect to identity is
// made there (login_init below), where a session that cannot be used gets
// its explanation instead of another round trip.

add_filter('logout_url', function ($url, $redirect = '') {
    if (solis_sso_is_breakglass(wp_get_current_user())) {
        return $url;
    }
    return solis_sso_identity_url('/logout') . '?return_to=' . rawurlencode($redirect ?: home_url('/'));
}, 10, 2);

// wp-login.php: everything goes to identity, except ?local=1 (the break-glass
// form) and a break-glass account's own logout.
add_action('login_init', function (): void {
    $action = $_REQUEST['action'] ?? 'login';
    if ($action === 'logout' || ($action === 'login' && isset($_GET['local']))) {
        return;
    }
    if ($action === 'login' && $_SERVER['REQUEST_METHOD'] === 'POST') {
        return; // the authenticate filter below answers it
    }
    // Identity has signed this browser in, and WordPress still cannot use the
    // session: sending it back would only come straight here again.
    if (($problem = $GLOBALS['solis_sso_problem'] ?? null) !== null) {
        $other = solis_sso_identity_url('/logout') . '?return_to=' . rawurlencode(home_url('/'));
        wp_die('<p>' . esc_html($problem) . '</p><p><a href="' . esc_url($other) . '">Sign in as someone else</a></p>',
            'Cannot sign you in', ['response' => 403]);
    }
    $redirect = isset($_REQUEST['redirect_to']) ? wp_unslash($_REQUEST['redirect_to']) : home_url('/');
    wp_redirect(solis_sso_identity_url('/login') . '?return_to=' . rawurlencode(wp_validate_redirect($redirect, home_url('/'))));
    exit;
});

// A site's own login page (Ultimate Member's /login, a menu link to it) would
// only offer a form that refuses every password, so it goes the same way.
// site_url() and not wp_login_url(): a theme filtering login_url back to this
// page would otherwise redirect it to itself forever. Priority 0 is ahead of
// Ultimate Member's own redirects. A POST is left to the authenticate filter.
add_action('template_redirect', function (): void {
    $pages = array_filter(array_map('trim', explode(',', defined('SOLIS_LOGIN_PAGES') ? SOLIS_LOGIN_PAGES : 'login')));
    if (!$pages || !is_page($pages) || !in_array($_SERVER['REQUEST_METHOD'], ['GET', 'HEAD'], true)) {
        return;
    }
    $redirect = isset($_GET['redirect_to']) ? wp_unslash($_GET['redirect_to']) : home_url('/');
    if (is_user_logged_in()) {
        wp_safe_redirect($redirect);
    } else {
        wp_safe_redirect(add_query_arg('redirect_to', rawurlencode($redirect), site_url('wp-login.php', 'login')));
    }
    exit;
}, 0);

// Passwords (form, XML-RPC) work only for break-glass accounts.
add_filter('authenticate', function ($user) {
    if ($user instanceof WP_User && !solis_sso_is_breakglass($user)) {
        return new WP_Error('solis_sso', 'Sign in through ' . esc_html(parse_url(SOLIS_IDENTITY_BASE, PHP_URL_HOST)) . '.');
    }
    return $user;
}, 100);

add_filter('wp_is_application_passwords_available_for_user', fn ($ok, $user) => $ok && solis_sso_is_breakglass($user), 10, 2);
add_filter('allow_password_reset', fn ($ok, $user_id) => $ok && solis_sso_is_breakglass(get_user_by('id', $user_id)), 10, 2);
add_filter('pre_option_users_can_register', fn () => 0);
add_filter('show_password_fields', fn ($show, $user = null) => $show && solis_sso_is_breakglass($user ?? wp_get_current_user()), 10, 2);

// ── WP-CLI ───────────────────────────────────────────────────────────────────

if (defined('WP_CLI') && WP_CLI) {
    WP_CLI::add_command('solis export', function (): void {
        $out = fopen('php://stdout', 'w');
        fputcsv($out, ['email', 'name', 'roles']);
        foreach (get_users(['fields' => 'all']) as $user) {
            if ($user->user_email === '') {
                continue;
            }
            fputcsv($out, [strtolower($user->user_email), $user->display_name, implode(',', $user->roles)]);
        }
    }, ['shortdesc' => 'Write every account as CSV (email,name,roles) for bin/wordpress_roles.']);

    /**
     * Checks the configuration, and says what a session token would do here.
     *
     * [--token=<jwt>]
     * : A solis_session cookie value, copied from the browser's dev tools.
     */
    WP_CLI::add_command('solis doctor', function ($args, $assoc): void {
        foreach (['SOLIS_IDENTITY_BASE', 'SOLIS_MOUNTPOINT', 'SOLIS_TENANT', 'SOLIS_APP', 'SOLIS_BREAKGLASS', 'SOLIS_SESSION_SRC'] as $c) {
            WP_CLI::log(sprintf('%-20s %s', $c, defined($c) ? var_export(constant($c), true) : '(not set)'));
        }
        WP_CLI::log(sprintf('%-20s %s', 'PHP', PHP_VERSION));
        WP_CLI::log(sprintf('%-20s %s', 'multisite', is_multisite() ? 'yes, site ' . get_current_blog_id() : 'no'));
        WP_CLI::log(sprintf('%-20s %s', 'library', (new \ReflectionClass(\Solis\Session\Session::class))->getFileName()));
        foreach (array_filter(array_map('trim', explode(',', defined('SOLIS_BREAKGLASS') ? SOLIS_BREAKGLASS : ''))) as $login) {
            WP_CLI::log(sprintf('%-20s %s', 'break-glass', $login . (username_exists($login) ? '' : '  <- no such account')));
        }
        foreach (['SOLIS_IDENTITY_BASE', 'SOLIS_TENANT'] as $c) {
            if (!defined($c) || constant($c) === '') {
                WP_CLI::error("$c is required");
            }
        }

        $url = solis_sso_identity_url('/login');
        $res = wp_remote_get($url, ['timeout' => 10, 'redirection' => 0]);
        $code = is_wp_error($res) ? $res->get_error_message() : wp_remote_retrieve_response_code($res);
        WP_CLI::log(sprintf('%-20s %s  %s', 'login page', $code, $url));
        if ($code === 404) {
            WP_CLI::warning("identity knows no application '" . solis_sso_app() . "' in '" . SOLIS_TENANT . "'");
        }
        $jwks = rtrim(SOLIS_IDENTITY_BASE, '/') . (trim((string) (defined('SOLIS_MOUNTPOINT') ? SOLIS_MOUNTPOINT : ''), '/') === '' ? '' : '/' . trim(SOLIS_MOUNTPOINT, '/')) . '/.well-known/jwks.json';
        $res = wp_remote_get($jwks, ['timeout' => 10]);
        if (is_wp_error($res) || wp_remote_retrieve_response_code($res) !== 200) {
            WP_CLI::error('cannot fetch ' . $jwks . ': ' . (is_wp_error($res) ? $res->get_error_message() : wp_remote_retrieve_response_code($res))
                . ' — this server must reach identity, or no one can sign in');
        }
        WP_CLI::log(sprintf('%-20s %s  %s', 'signing keys', 200, $jwks));

        if (empty($assoc['token'])) {
            WP_CLI::success('configuration looks usable; pass --token=<solis_session value> to check a person');
            return;
        }
        if (($problem = solis_sso_session_problem($assoc['token'])) !== null) {
            WP_CLI::error($problem);
        }
        try {
            $jwks_obj = new \Solis\Session\Jwks($jwks, 0);
            $claims = new \Solis\Session\Claims(\Solis\Session\Jwt::verify($assoc['token'], $jwks_obj, 60, null, solis_sso_app()));
        } catch (\Solis\Session\Exception $e) {
            WP_CLI::error('token refused: ' . $e->getMessage() . ' (sign in again at identity for a fresh one)');
        }
        WP_CLI::log(sprintf('%-20s %s (%s)', 'account', $claims->subject(), $claims->email()));
        WP_CLI::log(sprintf('%-20s %s', 'app roles', implode(', ', $claims->appRoles(solis_sso_app()))));
        WP_CLI::log(sprintf('%-20s %s', 'WordPress roles', implode(', ', solis_sso_wp_roles($claims->appRoles(solis_sso_app())))));
        $linked = get_users(['blog_id' => 0, 'meta_key' => SOLIS_SSO_META, 'meta_value' => $claims->subject(), 'number' => 1]);
        $by_mail = $claims->email() !== '' ? get_user_by('email', $claims->email()) : false;
        WP_CLI::log(sprintf('%-20s %s', 'WordPress account', $linked ? $linked[0]->user_login . ' (linked)'
            : ($by_mail ? $by_mail->user_login . ' (by address' . ((user_can($by_mail, 'manage_options') || is_super_admin($by_mail->ID)) ? ' — an administrator: link by hand' : '') . ')'
            : '(none yet — created at first sign-in)')));
        WP_CLI::success('this token signs in');
    });

    /**
     * Ends every WordPress session except the break-glass accounts'.
     *
     * [--scramble-passwords]
     * : Also replace their passwords with random ones, so they stay unusable
     *   should this plugin ever be removed.
     *
     * [--yes]
     * : Do not ask for confirmation.
     */
    WP_CLI::add_command('solis lockdown', function ($args, $assoc): void {
        $scramble = isset($assoc['scramble-passwords']);
        WP_CLI::confirm('End all WordPress sessions' . ($scramble ? ' and scramble passwords' : '') . ' except break-glass?', $assoc);
        $n = 0;
        foreach (get_users(['fields' => 'all']) as $user) {
            if (solis_sso_is_breakglass($user)) {
                WP_CLI::log("kept {$user->user_login}");
                continue;
            }
            WP_Session_Tokens::get_instance($user->ID)->destroy_all();
            if ($scramble) {
                // wp_set_password rather than wp_update_user, which would mail
                // every account about the change.
                wp_set_password(wp_generate_password(40, true, true), $user->ID);
            }
            $n++;
        }
        WP_CLI::success("{$n} accounts locked out of WordPress's own login.");
    });
}
