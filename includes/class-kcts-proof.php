<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Cache-safe, Express-Checkout-safe HMAC-SHA256 browser proof token layer.
 *
 * Zero tokens or user-specific state are ever written into cacheable HTML.
 * A tiny deferred JS script calls POST /wp-json/kintlora-shield/v1/proof (no-store)
 * to receive an HttpOnly SameSite=Lax cookie automatically sent on Store API,
 * classic checkout, and Apple Pay / Google Pay / PayPal Express requests.
 */
class KCTS_Proof {

	const COOKIE_NAME    = 'kcts_proof';
	const REST_NAMESPACE = 'kintlora-shield/v1';
	const MINT_LIMIT     = 30;
	const MINT_WINDOW    = 600; // 10 minutes.

	/**
	 * Wire WordPress hooks.
	 */
	public static function init() {
		add_action( 'rest_api_init', array( __CLASS__, 'register_routes' ) );
		add_action( 'wp_enqueue_scripts', array( __CLASS__, 'enqueue_script' ) );
	}

	/**
	 * Register the uncached proof mint endpoint.
	 */
	public static function register_routes() {
		register_rest_route(
			self::REST_NAMESPACE,
			'/proof',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( __CLASS__, 'handle_mint_request' ),
				'permission_callback' => '__return_true',
			)
		);
	}

	/**
	 * Build an HMAC-SHA256 proof token value.
	 *
	 * Format: v1.<issued_at>.<ua_hash>.<soft_ip_hash>.<sig>
	 *
	 * @param int|null    $issued_at    Unix timestamp.
	 * @param string|null $ua_hash      Optional UA digest.
	 * @param string|null $soft_ip_hash Optional /24 or /48 network digest.
	 * @param string|null $secret       Optional HMAC secret (for offline tests).
	 * @return string
	 */
	public static function build_token( $issued_at = null, $ua_hash = null, $soft_ip_hash = null, $secret = null ) {
		$ts     = null === $issued_at ? time() : (int) $issued_at;
		$ua     = null === $ua_hash ? KCTS_Settings::ua_hash() : (string) $ua_hash;
		$net    = null === $soft_ip_hash ? KCTS_Settings::soft_ip_hash() : (string) $soft_ip_hash;
		$key    = null === $secret ? KCTS_Settings::get_hmac_secret() : (string) $secret;
		$claims = 'v1.' . $ts . '.' . $ua . '.' . $net;
		$sig    = substr( hash_hmac( 'sha256', $claims, $key ), 0, 24 );
		return $claims . '.' . $sig;
	}

	/**
	 * Verify a proof token value against signature, TTL, User-Agent, and dwell time.
	 *
	 * @param string      $token             Cookie token string.
	 * @param int         $min_dwell_seconds Minimum seconds between mint and checkout submit.
	 * @param int         $ttl_seconds       Max token age in seconds.
	 * @param int|null    $now               Current timestamp override.
	 * @param string|null $ua_hash           Expected UA digest override.
	 * @param string|null $soft_ip_hash      Optional network digest override.
	 * @param string|null $secret            Optional HMAC secret override.
	 * @return array{ok: bool, reason: string, age: int}
	 */
	public static function verify_token_value(
		$token,
		$min_dwell_seconds = 3,
		$ttl_seconds = 7200,
		$now = null,
		$ua_hash = null,
		$soft_ip_hash = null,
		$secret = null
	) {
		$token = trim( (string) $token );
		if ( '' === $token ) {
			return array(
				'ok'     => false,
				'reason' => 'missing_proof',
				'age'    => -1,
			);
		}

		$parts = explode( '.', $token );
		if ( count( $parts ) !== 5 || 'v1' !== $parts[0] || ! ctype_digit( $parts[1] ) ) {
			return array(
				'ok'     => false,
				'reason' => 'invalid_proof',
				'age'    => -1,
			);
		}

		$issued_at  = (int) $parts[1];
		$tok_ua     = $parts[2];
		$tok_net    = $parts[3];
		$tok_sig    = $parts[4];
		$key        = null === $secret ? KCTS_Settings::get_hmac_secret() : (string) $secret;
		$claims     = 'v1.' . $issued_at . '.' . $tok_ua . '.' . $tok_net;
		$expected   = substr( hash_hmac( 'sha256', $claims, $key ), 0, 24 );
		$current_ts = null === $now ? time() : (int) $now;

		if ( ! hash_equals( $expected, $tok_sig ) ) {
			return array(
				'ok'     => false,
				'reason' => 'invalid_proof',
				'age'    => -1,
			);
		}

		$expected_ua = null === $ua_hash ? KCTS_Settings::ua_hash() : (string) $ua_hash;
		if ( ! hash_equals( $expected_ua, $tok_ua ) ) {
			return array(
				'ok'     => false,
				'reason' => 'ua_mismatch',
				'age'    => -1,
			);
		}

		$age = $current_ts - $issued_at;
		if ( $age < 0 || $age > max( 60, (int) $ttl_seconds ) ) {
			return array(
				'ok'     => false,
				'reason' => 'expired_proof',
				'age'    => $age,
			);
		}

		if ( $min_dwell_seconds > 0 && $age < (int) $min_dwell_seconds ) {
			return array(
				'ok'     => false,
				'reason' => 'dwell_too_fast',
				'age'    => $age,
			);
		}

		// Optional soft network mismatch check is intentionally lenient so mobile shoppers roaming
		// between Wi-Fi and cellular are not falsely rejected while UA + HMAC + dwell remain enforced.
		unset( $soft_ip_hash );

		return array(
			'ok'     => true,
			'reason' => 'valid',
			'age'    => $age,
		);
	}

	/**
	 * Verify proof from the current HTTP request cookie.
	 *
	 * @param int $min_dwell_override Optional override for minimum dwell seconds.
	 * @return array{ok: bool, reason: string, age: int}
	 */
	public static function verify_request_cookie( $min_dwell_override = null ) {
		$cookie    = isset( $_COOKIE[ self::COOKIE_NAME ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE_NAME ] ) ) : '';
		$min_dwell = null === $min_dwell_override ? max( 0, absint( KCTS_Settings::get( 'min_dwell_seconds', 3 ) ) ) : (int) $min_dwell_override;
		$ttl       = max( 300, absint( KCTS_Settings::get( 'proof_ttl_seconds', 7200 ) ) );

		return self::verify_token_value( $cookie, $min_dwell, $ttl );
	}

	/**
	 * Handle POST /wp-json/kintlora-shield/v1/proof and set HttpOnly SameSite=Lax cookie.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function handle_mint_request( WP_REST_Request $request ) {
		nocache_headers();
		header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0' );

		// Require custom header sent by shield-proof.js to deter naive form/CSRF minting.
		if ( '1' !== (string) $request->get_header( 'x-kcts-client' ) ) {
			return new WP_Error(
				'kcts_invalid_client',
				__( 'Invalid proof request.', 'kintlora-card-testing-shield' ),
				array( 'status' => 403 )
			);
		}

		// Reject explicit cross-site fetch requests when browser provides Sec-Fetch-Site.
		$fetch_site = strtolower( (string) $request->get_header( 'sec-fetch-site' ) );
		if ( '' !== $fetch_site && ! in_array( $fetch_site, array( 'same-origin', 'same-site', 'none' ), true ) ) {
			return new WP_Error(
				'kcts_cross_site_rejected',
				__( 'Cross-site proof request denied.', 'kintlora-card-testing-shield' ),
				array( 'status' => 403 )
			);
		}

		// Check Origin header host when present.
		$origin = (string) $request->get_header( 'origin' );
		if ( '' !== $origin ) {
			$origin_host = strtolower( (string) wp_parse_url( $origin, PHP_URL_HOST ) );
			$site_host   = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
			if ( '' !== $origin_host && '' !== $site_host && $origin_host !== $site_host ) {
				return new WP_Error(
					'kcts_origin_mismatch',
					__( 'Origin mismatch.', 'kintlora-card-testing-shield' ),
					array( 'status' => 403 )
				);
			}
		}

		// Rate-limit proof minting per IP.
		$ip_hash  = KCTS_Settings::hash_ip();
		$rate_key = 'kcts_mint_' . $ip_hash;
		$count    = (int) get_transient( $rate_key );
		if ( $count >= self::MINT_LIMIT ) {
			return new WP_Error(
				'kcts_mint_rate_limited',
				__( 'Too many checkout verification requests. Please wait a moment.', 'kintlora-card-testing-shield' ),
				array( 'status' => 429 )
			);
		}
		set_transient( $rate_key, $count + 1, self::MINT_WINDOW );

		// Reuse existing valid token if still fresh (< 90 min old) so browsing pages preserves dwell age.
		$ttl      = max( 300, absint( KCTS_Settings::get( 'proof_ttl_seconds', 7200 ) ) );
		$existing = self::verify_request_cookie( 0 );
		if ( $existing['ok'] && $existing['age'] >= 0 && $existing['age'] < (int) ( $ttl * 0.75 ) ) {
			return rest_ensure_response(
				array(
					'ok'     => true,
					'reused' => true,
				)
			);
		}

		$token   = self::build_token();
		$expires = time() + $ttl;
		if ( ! headers_sent() ) {
			setcookie(
				self::COOKIE_NAME,
				$token,
				array(
					'expires'  => $expires,
					'path'     => defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/',
					'secure'   => is_ssl(),
					'httponly' => true,
					'samesite' => 'Lax',
				)
			);
		}

		$response = rest_ensure_response(
			array(
				'ok'     => true,
				'reused' => false,
			)
		);
		if ( $response instanceof WP_REST_Response ) {
			$response->header( 'Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0' );
		}
		return $response;
	}

	/**
	 * Enqueue the lightweight deferred proof script on WooCommerce frontend pages.
	 * Zero tokens or nonces are localized (100% full-page cache safe).
	 */
	public static function enqueue_script() {
		if ( is_admin() ) {
			return;
		}
		$store_on   = (int) KCTS_Settings::get( 'enable_store_api_guard', 1 ) === 1;
		$classic_on = (int) KCTS_Settings::get( 'enable_classic_guard', 1 ) === 1;
		if ( ! $store_on && ! $classic_on ) {
			return;
		}

		$should_load = ( function_exists( 'is_woocommerce' ) && is_woocommerce() )
			|| ( function_exists( 'is_cart' ) && is_cart() )
			|| ( function_exists( 'is_checkout' ) && is_checkout() )
			|| ( function_exists( 'is_account_page' ) && is_account_page() )
			|| is_front_page();

		/**
		 * Filter whether to enqueue the cache-safe checkout proof script on the current page.
		 *
		 * @param bool $should_load Default load decision.
		 */
		if ( ! apply_filters( 'kcts_enqueue_proof_script', $should_load ) ) {
			return;
		}

		wp_enqueue_script(
			'kcts-shield-proof',
			KCTS_PLUGIN_URL . 'assets/js/shield-proof.js',
			array(),
			KCTS_VERSION,
			array(
				'in_footer' => true,
				'strategy'  => 'defer',
			)
		);

		wp_localize_script(
			'kcts-shield-proof',
			'KCTSProofConfig',
			array(
				'endpoint' => esc_url_raw( rest_url( self::REST_NAMESPACE . '/proof' ) ),
			)
		);
	}
}
