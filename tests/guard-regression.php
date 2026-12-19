<?php
/**
 * Offline regression test suite for Kintlora Checkout Guard.
 * Run: php tests/guard-regression.php
 */
if ( 'cli' !== PHP_SAPI ) {
	exit( 1 );
}

define( 'ABSPATH', __DIR__ . '/../' );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'DAY_IN_SECONDS', 86400 );

$GLOBALS['kcg_options']    = array();
$GLOBALS['kcg_transients'] = array();
$GLOBALS['kcg_logs']       = array();
$GLOBALS['kcg_notices']    = array();
$GLOBALS['kcg_mails']      = array();

function __( $s ) { return $s; }
function esc_html__( $s ) { return $s; }
function esc_html( $s ) { return $s; }
function esc_attr( $s ) { return $s; }
function esc_url_raw( $s ) { return $s; }
function sanitize_text_field( $s ) { return trim( (string) $s ); }
function sanitize_email( $s ) { return trim( strtolower( (string) $s ) ); }
function sanitize_key( $s ) { return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $s ) ); }
function wp_unslash( $s ) { return $s; }
function wp_salt() { return 'offline-unit-test-salt'; }
function wp_generate_password( $len = 48 ) { return str_repeat( 'a', $len ); }
function absint( $n ) { return abs( (int) $n ); }
function is_email( $e ) { return (bool) filter_var( $e, FILTER_VALIDATE_EMAIL ); }
function is_user_logged_in() { return false; }
function current_user_can() { return false; }
function apply_filters( $hook, $val ) { return $val; }
function add_action() {}
function add_filter() {}
function admin_url( $p = '' ) { return 'https://example.test/wp-admin/' . $p; }
function wp_specialchars_decode( $s ) { return $s; }
function wp_json_encode( $v, $flags = 0 ) { return json_encode( $v, $flags ); }
function current_time( $type ) { return 'mysql' === $type ? gmdate( 'Y-m-d H:i:s' ) : time(); }
function get_option( $k, $d = false ) { return array_key_exists( $k, $GLOBALS['kcg_options'] ) ? $GLOBALS['kcg_options'][ $k ] : $d; }
function add_option( $k, $v ) { if ( ! array_key_exists( $k, $GLOBALS['kcg_options'] ) ) { $GLOBALS['kcg_options'][ $k ] = $v; } }
function update_option( $k, $v ) { $GLOBALS['kcg_options'][ $k ] = $v; }
function get_transient( $k ) { return $GLOBALS['kcg_transients'][ $k ] ?? false; }
function set_transient( $k, $v ) { $GLOBALS['kcg_transients'][ $k ] = $v; }
function delete_transient( $k ) { unset( $GLOBALS['kcg_transients'][ $k ] ); }
function wc_add_notice( $m, $t ) { $GLOBALS['kcg_notices'][] = array( $t, $m ); }
function wp_mail( $to, $subject, $body ) { $GLOBALS['kcg_mails'][] = compact( 'to', 'subject', 'body' ); return true; }
function wp_remote_post() { return array( 'response' => array( 'code' => 200 ) ); }

class WP_Error {
	public function __construct( public $code, public $message, public $data = array() ) {}
}
class WP_REST_Request {
	private $method = 'POST';
	private $route = '';
	private $body = array();
	private $headers = array();
	public function __construct( $method, $route, $body = array(), $headers = array() ) {
		$this->method  = $method;
		$this->route   = $route;
		$this->body    = $body;
		$this->headers = array_change_key_case( $headers, CASE_LOWER );
	}
	public function get_method() { return $this->method; }
	public function get_route() { return $this->route; }
	public function get_json_params() { return $this->body; }
	public function get_body() { return json_encode( $this->body ); }
	public function get_header( $name ) { return $this->headers[ strtolower( $name ) ] ?? ''; }
}
class WP_REST_Server {}

require_once ABSPATH . 'includes/class-kcg-settings.php';
require_once ABSPATH . 'includes/class-kcg-logger.php';
require_once ABSPATH . 'includes/class-kcg-proof.php';
require_once ABSPATH . 'includes/class-kcg-velocity.php';
require_once ABSPATH . 'includes/class-kcg-guard.php';

function assert_true( $cond, $msg ) {
	if ( ! $cond ) {
		fwrite( STDERR, "FAIL: {$msg}\n" );
		exit( 1 );
	}
}

$_SERVER['REMOTE_ADDR']     = '203.0.113.42';
$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 TestBrowser/1.0';
$GLOBALS['kcg_options']['blogname']    = 'Unit Test Shop';
$GLOBALS['kcg_options']['admin_email'] = 'admin@example.test';
KCG_Settings::ensure_defaults();

// 1. HMAC Proof signing, verification, tamper rejection, UA mismatch, dwell time.
$secret  = 'test-secret-1234567890';
$ua      = KCG_Settings::ua_hash( 'Mozilla/5.0 TestBrowser/1.0' );
$other   = KCG_Settings::ua_hash( 'curl/8.0' );
$net     = KCG_Settings::soft_ip_hash( '203.0.113.42' );
$now     = 1700000100;

$tok = KCG_Proof::build_token( $now - 5, $ua, $net, $secret );
$res = KCG_Proof::verify_token_value( $tok, 3, 7200, $now, $ua, $net, $secret );
assert_true( true === $res['ok'] && 5 === $res['age'], 'Valid proof >= 3s dwell must pass' );

$fast = KCG_Proof::build_token( $now - 1, $ua, $net, $secret );
$res  = KCG_Proof::verify_token_value( $fast, 3, 7200, $now, $ua, $net, $secret );
assert_true( false === $res['ok'] && 'dwell_too_fast' === $res['reason'], 'Proof < 3s dwell must fail' );

$res = KCG_Proof::verify_token_value( $tok . 'x', 3, 7200, $now, $ua, $net, $secret );
assert_true( false === $res['ok'] && 'invalid_proof' === $res['reason'], 'Tampered signature must fail' );

$res = KCG_Proof::verify_token_value( $tok, 3, 7200, $now, $other, $net, $secret );
assert_true( false === $res['ok'] && 'ua_mismatch' === $res['reason'], 'UA mismatch must fail' );

$old = KCG_Proof::build_token( $now - 9000, $ua, $net, $secret );
$res = KCG_Proof::verify_token_value( $old, 3, 7200, $now, $ua, $net, $secret );
assert_true( false === $res['ok'] && 'expired_proof' === $res['reason'], 'Expired token must fail' );

$res = KCG_Proof::verify_token_value( '', 3, 7200, $now, $ua, $net, $secret );
assert_true( false === $res['ok'] && 'missing_proof' === $res['reason'], 'Empty token must fail' );

// 2. Store API route matching (all 6 routes + batch distinction).
assert_true( KCG_Guard::is_guarded_store_api_request( 'POST', '/wc/store/v1/checkout' ), 'v1/checkout POST guarded' );
assert_true( KCG_Guard::is_guarded_store_api_request( 'POST', '/wc/store/checkout' ), 'unversioned checkout POST guarded' );
assert_true( KCG_Guard::is_guarded_store_api_request( 'POST', '/wc/store/v1/checkout/123' ), 'v1/checkout/{id} guarded' );
assert_true( KCG_Guard::is_guarded_store_api_request( 'POST', '/wc/store/checkout/123' ), 'unversioned checkout/{id} guarded' );
assert_true( ! KCG_Guard::is_guarded_store_api_request( 'GET', '/wc/store/v1/checkout' ), 'GET checkout is not blocked' );
assert_true(
	KCG_Guard::is_guarded_store_api_request(
		'POST',
		'/wc/store/v1/batch',
		array( 'requests' => array( array( 'method' => 'POST', 'path' => '/wc/store/v1/checkout' ) ) )
	),
	'Batch containing checkout POST must be guarded'
);
assert_true(
	! KCG_Guard::is_guarded_store_api_request(
		'POST',
		'/wc/store/batch',
		array( 'requests' => array( array( 'method' => 'GET', 'path' => '/wc/store/v1/cart' ) ) )
	),
	'Batch containing only cart GET must NOT be guarded'
);

// 3. Disposable email detection & custom domains (gmail.com allowed).
assert_true( KCG_Settings::is_blocked_email_domain( 'bot@mailinator.com' ), 'mailinator.com blocked' );
assert_true( KCG_Settings::is_blocked_email_domain( 'bot@sub.yopmail.com' ), 'sub.yopmail.com blocked' );
assert_true( ! KCG_Settings::is_blocked_email_domain( 'real.buyer@gmail.com' ), 'gmail.com allowed' );
$s = KCG_Settings::all();
$s['custom_blocked_domains'] = "evil-burner.example\n";
update_option( KCG_Settings::OPTION_KEY, $s );
assert_true( KCG_Settings::is_blocked_email_domain( 'x@evil-burner.example' ), 'Custom blocked domain enforced' );
assert_true( KCG_Settings::is_blocked_email_domain( 'x@sub.evil-burner.example' ), 'Custom subdomain blocked' );

// 4. Active vs Monitor mode on Store API.
unset( $_COOKIE[ KCG_Proof::COOKIE_NAME ] );
$req = new WP_REST_Request( 'POST', '/wc/store/v1/checkout', array( 'billing_address' => array( 'email' => 'buyer@gmail.com' ) ) );
$out = KCG_Guard::filter_rest_pre_dispatch( null, new WP_REST_Server(), $req );
assert_true( $out instanceof WP_Error && 'kcg_checkout_blocked' === $out->code, 'Active mode must block missing proof' );

$s['mode'] = 'monitor';
update_option( KCG_Settings::OPTION_KEY, $s );
$out = KCG_Guard::filter_rest_pre_dispatch( null, new WP_REST_Server(), $req );
assert_true( null === $out, 'Monitor mode must let request pass' );
$s['mode'] = 'active';
update_option( KCG_Settings::OPTION_KEY, $s );

// 5. Classic honeypot enforcement.
$GLOBALS['kcg_notices'] = array();
$_POST[ KCG_Guard::HONEYPOT_FIELD ] = 'http://spam.example';
$_POST['billing_email']              = 'real@gmail.com';
KCG_Guard::validate_classic_checkout();
assert_true( count( $GLOBALS['kcg_notices'] ) === 1, 'Classic honeypot must add error notice in active mode' );
unset( $_POST[ KCG_Guard::HONEYPOT_FIELD ] );

// 6. Global failure velocity circuit breaker + email alert + reset.
KCG_Velocity::reset_emergency();
assert_true( ! KCG_Velocity::is_emergency_active(), 'Emergency initially inactive' );
for ( $i = 1; $i <= 10; $i++ ) {
	KCG_Velocity::record_failure(
		array(
			'ip_hash'      => 'rotating_ip_' . $i,
			'email_domain' => 'example.com',
			'order_id'     => 1000 + $i,
		)
	);
}
assert_true( KCG_Velocity::is_emergency_active(), 'Global failure spike across rotating IPs must trip Emergency Shield' );
assert_true( count( $GLOBALS['kcg_mails'] ) === 1, 'Emergency alert email must be dispatched once' );
KCG_Velocity::reset_emergency();
assert_true( ! KCG_Velocity::is_emergency_active(), 'Emergency reset must clear shield' );

// 7. CSV formula injection guard.
assert_true( KCG_Logger::csv_cell( '=CMD()' ) === '"\'=CMD()"', 'CSV cell must prefix formula characters' );

echo "All KCG offline regression tests passed!\n";
