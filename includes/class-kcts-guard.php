<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Core request guard for WooCommerce Store API checkout/batch routes and classic checkout.
 */
class KCTS_Guard {

	const HONEYPOT_FIELD = 'kcts_company_website';

	/**
	 * Wire WooCommerce Store API and classic checkout hooks.
	 */
	public static function init() {
		add_filter( 'rest_pre_dispatch', array( __CLASS__, 'filter_rest_pre_dispatch' ), 5, 3 );
		add_action( 'woocommerce_checkout_before_order_review_heading', array( __CLASS__, 'render_honeypot_field' ) );
		add_action( 'woocommerce_checkout_process', array( __CLASS__, 'validate_classic_checkout' ), 5 );
	}

	/**
	 * Determine whether a REST method + route targets WooCommerce Store API checkout (directly or via batch).
	 *
	 * @param string               $method   HTTP method.
	 * @param string               $route    REST route path.
	 * @param array<string, mixed> $body     Parsed JSON body (used to inspect batch sub-requests).
	 * @return bool
	 */
	public static function is_guarded_store_api_request( $method, $route, array $body = array() ) {
		$method = strtoupper( (string) $method );
		if ( ! in_array( $method, array( 'POST', 'PUT' ), true ) ) {
			return false;
		}
		$route = '/' . ltrim( (string) $route, '/' );

		// Direct checkout routes (both versioned /v1/ and unversioned alias in WC 11+).
		if ( preg_match( '#^/wc/store(?:/v1)?/checkout(?:/\d+)?/?$#i', $route ) ) {
			return true;
		}

		// Batch routes: guard ONLY if at least one sub-request targets checkout.
		if ( preg_match( '#^/wc/store(?:/v1)?/batch/?$#i', $route ) ) {
			$requests = isset( $body['requests'] ) && is_array( $body['requests'] ) ? $body['requests'] : array();
			foreach ( $requests as $sub ) {
				if ( ! is_array( $sub ) ) {
					continue;
				}
				$sub_path   = '/' . ltrim( (string) ( $sub['path'] ?? '' ), '/' );
				$sub_method = strtoupper( (string) ( $sub['method'] ?? 'POST' ) );
				if ( in_array( $sub_method, array( 'POST', 'PUT' ), true )
					&& preg_match( '#^/wc/store(?:/v1)?/checkout(?:/\d+)?(?:\?.*)?$#i', $sub_path ) ) {
					return true;
				}
			}
		}

		return false;
	}

	/**
	 * Extract billing email from a Store API checkout or batch payload.
	 *
	 * @param array<string, mixed> $body Request JSON body.
	 * @return string
	 */
	public static function extract_email_from_store_api_body( array $body ) {
		if ( isset( $body['billing_address']['email'] ) && is_string( $body['billing_address']['email'] ) ) {
			return sanitize_email( $body['billing_address']['email'] );
		}
		if ( isset( $body['requests'] ) && is_array( $body['requests'] ) ) {
			foreach ( $body['requests'] as $sub ) {
				if ( is_array( $sub ) && isset( $sub['body']['billing_address']['email'] ) && is_string( $sub['body']['billing_address']['email'] ) ) {
					return sanitize_email( $sub['body']['billing_address']['email'] );
				}
			}
		}
		return '';
	}

	/**
	 * Extract optional Cloudflare Turnstile token from a Store API request.
	 *
	 * @param WP_REST_Request      $request Request object.
	 * @param array<string, mixed> $body    Parsed JSON body.
	 * @return string
	 */
	private static function extract_turnstile_token( WP_REST_Request $request, array $body ) {
		$hdr = (string) $request->get_header( 'x-cf-turnstile-response' );
		if ( '' !== $hdr ) {
			return sanitize_text_field( $hdr );
		}
		if ( isset( $body['extensions']['kintlora_card_testing_shield']['turnstile_token'] ) ) {
			return sanitize_text_field( (string) $body['extensions']['kintlora_card_testing_shield']['turnstile_token'] );
		}
		if ( isset( $body['cf_turnstile_response'] ) ) {
			return sanitize_text_field( (string) $body['cf_turnstile_response'] );
		}
		return '';
	}

	/**
	 * Verify optional Cloudflare Turnstile response token.
	 *
	 * @param string $token Token string.
	 * @return bool
	 */
	public static function verify_turnstile( $token ) {
		if ( ! KCTS_Settings::has_turnstile() ) {
			return true;
		}
		$token = trim( (string) $token );
		if ( '' === $token ) {
			return false;
		}
		$resp = wp_safe_remote_post(
			// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Server-side Turnstile siteverify REST API call, not a remote asset.
			'https://challenges.cloudflare.com/turnstile/v0/siteverify',
			array(
				'timeout' => 5,
				'body'    => array(
					'secret'   => (string) KCTS_Settings::get( 'turnstile_secret_key', '' ),
					'response' => $token,
					'remoteip' => KCTS_Settings::get_client_ip(),
				),
			)
		);
		if ( is_wp_error( $resp ) ) {
			// Fail open on transient Cloudflare outage so legitimate buyers are not stranded.
			return true;
		}
		$data = json_decode( (string) wp_remote_retrieve_body( $resp ), true );
		return is_array( $data ) && ! empty( $data['success'] );
	}

	/**
	 * Intercept WooCommerce Store API checkout requests before order creation or gateway calls.
	 *
	 * @param mixed           $result  Pre-dispatch result.
	 * @param WP_REST_Server  $server  REST server instance.
	 * @param WP_REST_Request $request Incoming request.
	 * @return mixed
	 */
	public static function filter_rest_pre_dispatch( $result, $server, $request ) {
		if ( null !== $result || ! ( $request instanceof WP_REST_Request ) ) {
			return $result;
		}
		if ( (int) KCTS_Settings::get( 'enable_store_api_guard', 1 ) !== 1 ) {
			return $result;
		}

		$route  = (string) $request->get_route();
		$method = (string) $request->get_method();
		$body   = $request->get_json_params();
		if ( ! is_array( $body ) ) {
			$raw  = (string) $request->get_body();
			$body = '' !== $raw ? json_decode( $raw, true ) : array();
			if ( ! is_array( $body ) ) {
				$body = array();
			}
		}

		if ( ! self::is_guarded_store_api_request( $method, $route, $body ) ) {
			return $result;
		}

		// Always allow shop managers testing checkout.
		if ( is_user_logged_in() && current_user_can( 'manage_woocommerce' ) ) {
			return $result;
		}

		$ip_hash      = KCTS_Settings::hash_ip();
		$email        = self::extract_email_from_store_api_body( $body );
		$email_domain = KCTS_Settings::email_domain( $email );

		// 1. Velocity block (per IP) — applies even to logged-in users.
		if ( KCTS_Velocity::is_ip_blocked( $ip_hash ) ) {
			return self::enforce_decision(
				'ip_velocity',
				__( 'Too many failed payment attempts from your connection. Please wait a few minutes and try again.', 'kintlora-card-testing-shield' ),
				429,
				'store_api',
				$route,
				$ip_hash,
				$email_domain,
				array(),
				$result
			);
		}

		// 2. Global Emergency Shield policy.
		$emergency = KCTS_Velocity::is_emergency_active();
		if ( $emergency && ! is_user_logged_in() && 'pause_guest_checkout' === KCTS_Settings::get( 'emergency_action', 'strict_proof_or_turnstile' ) ) {
			return self::enforce_decision(
				'emergency_shield',
				__( 'Guest checkout is temporarily paused due to high automated traffic. Please sign in or try again shortly.', 'kintlora-card-testing-shield' ),
				429,
				'store_api',
				$route,
				$ip_hash,
				$email_domain,
				array( 'emergency_remaining' => KCTS_Velocity::get_emergency_remaining_seconds() ),
				$result
			);
		}

		// 3. Disposable / blocked email domain check.
		if ( '' !== $email && KCTS_Settings::is_blocked_email_domain( $email ) ) {
			return self::enforce_decision(
				'disposable_email',
				__( 'Please use a permanent email address to complete your order.', 'kintlora-card-testing-shield' ),
				403,
				'store_api',
				$route,
				$ip_hash,
				$email_domain,
				array(),
				$result
			);
		}

		// Exempt logged-in customers from proof cookie check if merchant opted in (and not under emergency).
		if ( ! $emergency && is_user_logged_in() && (int) KCTS_Settings::get( 'exempt_logged_in', 1 ) === 1 ) {
			return $result;
		}

		// 4. Cache-safe & Express-Checkout-safe browser proof check.
		$min_dwell = max( 0, absint( KCTS_Settings::get( 'min_dwell_seconds', 3 ) ) );
		if ( $emergency ) {
			$min_dwell = max( $min_dwell, 5 );
		}
		$proof = KCTS_Proof::verify_request_cookie( $min_dwell );
		if ( ! $proof['ok'] ) {
			$reason = 'missing_proof' === $proof['reason'] ? 'store_api_no_proof' : $proof['reason'];
			return self::enforce_decision(
				$reason,
				__( 'Checkout verification failed. Please refresh the checkout page and try again.', 'kintlora-card-testing-shield' ),
				403,
				'store_api',
				$route,
				$ip_hash,
				$email_domain,
				array( 'proof_age' => $proof['age'] ),
				$result
			);
		}

		// 5. Optional Cloudflare Turnstile escalation during Emergency Shield.
		if ( $emergency && KCTS_Settings::has_turnstile() && 'strict_proof_or_turnstile' === KCTS_Settings::get( 'emergency_action', 'strict_proof_or_turnstile' ) ) {
			$ts_token = self::extract_turnstile_token( $request, $body );
			if ( ! self::verify_turnstile( $ts_token ) ) {
				return self::enforce_decision(
					'turnstile_failed',
					__( 'Additional security verification is temporarily required. Please refresh and complete the check.', 'kintlora-card-testing-shield' ),
					403,
					'store_api',
					$route,
					$ip_hash,
					$email_domain,
					array(),
					$result
				);
			}
		}

		return $result;
	}

	/**
	 * Render accessible off-screen honeypot input on classic checkout forms.
	 */
	public static function render_honeypot_field() {
		if ( (int) KCTS_Settings::get( 'enable_classic_guard', 1 ) !== 1 || (int) KCTS_Settings::get( 'enable_honeypot', 1 ) !== 1 ) {
			return;
		}
		echo '<div style="position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden;" aria-hidden="true">';
		echo '<label for="' . esc_attr( self::HONEYPOT_FIELD ) . '">' . esc_html__( 'Leave this field empty', 'kintlora-card-testing-shield' ) . '</label>';
		echo '<input type="text" name="' . esc_attr( self::HONEYPOT_FIELD ) . '" id="' . esc_attr( self::HONEYPOT_FIELD ) . '" value="" tabindex="-1" autocomplete="off">';
		echo '</div>';
	}

	/**
	 * Validate classic checkout submission before order creation.
	 */
	public static function validate_classic_checkout() {
		if ( (int) KCTS_Settings::get( 'enable_classic_guard', 1 ) !== 1 ) {
			return;
		}
		if ( is_user_logged_in() && current_user_can( 'manage_woocommerce' ) ) {
			return;
		}

		$ip_hash = KCTS_Settings::hash_ip();
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- WooCommerce verifies checkout nonce prior to woocommerce_checkout_process.
		$email        = isset( $_POST['billing_email'] ) ? sanitize_email( wp_unslash( $_POST['billing_email'] ) ) : '';
		$email_domain = KCTS_Settings::email_domain( $email );
		$mode         = (string) KCTS_Settings::get( 'mode', 'active' );
		$route        = 'classic_checkout';

		// 1. Honeypot check.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- WooCommerce verifies checkout nonce.
		$honeypot_val = isset( $_POST[ self::HONEYPOT_FIELD ] ) ? trim( sanitize_text_field( wp_unslash( $_POST[ self::HONEYPOT_FIELD ] ) ) ) : '';
		if ( (int) KCTS_Settings::get( 'enable_honeypot', 1 ) === 1 && '' !== $honeypot_val ) {
			self::record_classic_event( 'honeypot', __( 'Unable to process checkout request.', 'kintlora-card-testing-shield' ), $mode, $route, $ip_hash, $email_domain );
			return;
		}

		// 2. Per-IP velocity block.
		if ( KCTS_Velocity::is_ip_blocked( $ip_hash ) ) {
			self::record_classic_event( 'ip_velocity', __( 'Too many failed payment attempts from your connection. Please wait a few minutes and try again.', 'kintlora-card-testing-shield' ), $mode, $route, $ip_hash, $email_domain );
			return;
		}

		// 3. Emergency Shield guest pause.
		$emergency = KCTS_Velocity::is_emergency_active();
		if ( $emergency && ! is_user_logged_in() && 'pause_guest_checkout' === KCTS_Settings::get( 'emergency_action', 'strict_proof_or_turnstile' ) ) {
			self::record_classic_event( 'emergency_shield', __( 'Guest checkout is temporarily paused due to high automated traffic. Please sign in or try again shortly.', 'kintlora-card-testing-shield' ), $mode, $route, $ip_hash, $email_domain );
			return;
		}

		// 4. Disposable email domain check.
		if ( '' !== $email && KCTS_Settings::is_blocked_email_domain( $email ) ) {
			self::record_classic_event( 'disposable_email', __( 'Please use a permanent email address to complete your order.', 'kintlora-card-testing-shield' ), $mode, $route, $ip_hash, $email_domain );
			return;
		}

		if ( ! $emergency && is_user_logged_in() && (int) KCTS_Settings::get( 'exempt_logged_in', 1 ) === 1 ) {
			return;
		}

		// 5. Cache-safe proof token check.
		$min_dwell = max( 0, absint( KCTS_Settings::get( 'min_dwell_seconds', 3 ) ) );
		if ( $emergency ) {
			$min_dwell = max( $min_dwell, 5 );
		}
		$proof = KCTS_Proof::verify_request_cookie( $min_dwell );
		if ( ! $proof['ok'] ) {
			$reason = 'missing_proof' === $proof['reason'] ? 'classic_no_proof' : $proof['reason'];
			self::record_classic_event( $reason, __( 'Checkout verification failed. Please refresh the checkout page and try again.', 'kintlora-card-testing-shield' ), $mode, $route, $ip_hash, $email_domain, array( 'proof_age' => $proof['age'] ) );
		}
	}

	/**
	 * Log classic event and optionally add WooCommerce checkout error in active mode.
	 *
	 * @param string               $reason       Reason code.
	 * @param string               $message      Customer-facing notice.
	 * @param string               $mode         'active' or 'monitor'.
	 * @param string               $route        Channel route label.
	 * @param string               $ip_hash      Hashed IP.
	 * @param string               $email_domain Domain only.
	 * @param array<string, mixed> $details      Extra details.
	 */
	private static function record_classic_event( $reason, $message, $mode, $route, $ip_hash, $email_domain, array $details = array() ) {
		$is_active = 'active' === $mode;
		KCTS_Logger::log(
			array(
				'event_type'   => $is_active ? 'blocked' : 'monitored',
				'reason_code'  => $reason,
				'channel'      => 'classic',
				'ip_hash'      => $ip_hash,
				'email_domain' => $email_domain,
				'route'        => $route,
				'details'      => $details,
			)
		);
		if ( $is_active && function_exists( 'wc_add_notice' ) ) {
			wc_add_notice( $message, 'error' );
		}
	}

	/**
	 * Log Store API decision and return WP_Error when in active mode.
	 *
	 * @param string               $reason       Reason code.
	 * @param string               $message      Error message.
	 * @param int                  $status       HTTP status (403 or 429).
	 * @param string               $channel      Channel label.
	 * @param string               $route        REST route path.
	 * @param string               $ip_hash      Hashed IP.
	 * @param string               $email_domain Email domain only.
	 * @param array<string, mixed> $details      Extra metadata.
	 * @param mixed                $passthrough  Original filter value for monitor mode.
	 * @return mixed
	 */
	private static function enforce_decision( $reason, $message, $status, $channel, $route, $ip_hash, $email_domain, array $details, $passthrough ) {
		$is_active = 'active' === KCTS_Settings::get( 'mode', 'active' );
		KCTS_Logger::log(
			array(
				'event_type'   => $is_active ? 'blocked' : 'monitored',
				'reason_code'  => $reason,
				'channel'      => $channel,
				'ip_hash'      => $ip_hash,
				'email_domain' => $email_domain,
				'route'        => $route,
				'details'      => $details,
			)
		);

		if ( ! $is_active ) {
			return $passthrough;
		}

		return new WP_Error(
			'kcts_checkout_blocked',
			$message,
			array(
				'status' => (int) $status,
				'reason' => $reason,
			)
		);
	}
}
