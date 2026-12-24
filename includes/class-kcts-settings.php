<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Settings, defaults, client IP resolution, disposable domain list, webhook validation, and readiness checks.
 */
class KCTS_Settings {

	const OPTION_KEY = 'kcts_settings';
	const SECRET_KEY = 'kcts_hmac_secret';

	/**
	 * Return default plugin settings.
	 *
	 * @return array<string, mixed>
	 */
	public static function defaults() {
		return array(
			'mode'                    => 'active', // 'active' | 'monitor'
			'enable_store_api_guard'  => 1,
			'enable_classic_guard'    => 1,
			'min_dwell_seconds'       => 3,
			'proof_ttl_seconds'       => 7200,
			'ip_fail_limit'           => 4,
			'ip_fail_window_min'      => 10,
			'ip_block_duration_min'   => 20,
			'global_fail_limit'       => 10,
			'global_fail_window_min'  => 5,
			'emergency_duration_min'  => 30,
			'emergency_action'        => 'strict_proof_or_turnstile', // 'strict_proof_or_turnstile' | 'pause_guest_checkout'
			'block_disposable_emails' => 1,
			'enable_honeypot'         => 1,
			'custom_blocked_domains'  => '',
			'exempt_logged_in'        => 1,
			'trust_cf_ip_header'      => 0,
			'alert_email'             => (string) get_option( 'admin_email', '' ),
			'webhook_url'             => '',
			'turnstile_secret_key'    => '',
			'log_retention_days'      => 30,
		);
	}

	/**
	 * Ensure default options and HMAC secret exist on activation.
	 */
	public static function ensure_defaults() {
		$current = get_option( self::OPTION_KEY, null );
		if ( ! is_array( $current ) ) {
			add_option( self::OPTION_KEY, self::defaults() );
		}
		if ( '' === (string) get_option( self::SECRET_KEY, '' ) ) {
			add_option( self::SECRET_KEY, wp_generate_password( 48, true, true ), '', false );
		}
	}

	/**
	 * Retrieve merged settings array.
	 *
	 * @return array<string, mixed>
	 */
	public static function all() {
		$saved = get_option( self::OPTION_KEY, array() );
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}
		return array_merge( self::defaults(), $saved );
	}

	/**
	 * Retrieve a single setting value.
	 *
	 * @param string $key     Setting key.
	 * @param mixed  $default Optional fallback.
	 * @return mixed
	 */
	public static function get( $key, $default = null ) {
		$all = self::all();
		if ( array_key_exists( $key, $all ) ) {
			return $all[ $key ];
		}
		return $default;
	}

	/**
	 * Sanitize and validate an optional webhook URL against SSRF risks.
	 *
	 * Allows only public HTTPS URLs without embedded credentials.
	 *
	 * @param string $raw_url Raw user-supplied URL.
	 * @return string Validated HTTPS URL, or empty string if invalid/unsafe.
	 */
	public static function sanitize_webhook_url( $raw_url ) {
		$url = esc_url_raw( trim( (string) $raw_url ), array( 'https' ) );
		if ( '' === $url || ! preg_match( '#^https://#i', $url ) ) {
			return '';
		}
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) || ! empty( $parts['user'] ) || ! empty( $parts['pass'] ) ) {
			return '';
		}
		if ( function_exists( 'wp_http_validate_url' ) ) {
			$validated = wp_http_validate_url( $url );
			if ( false === $validated || ! is_string( $validated ) ) {
				return '';
			}
			$url = $validated;
		}
		return $url;
	}

	/**
	 * Retrieve site-specific HMAC secret (lazily created if missing).
	 *
	 * @return string
	 */
	public static function get_hmac_secret() {
		$secret = (string) get_option( self::SECRET_KEY, '' );
		if ( strlen( $secret ) < 16 ) {
			$secret = wp_generate_password( 48, true, true );
			update_option( self::SECRET_KEY, $secret, false );
		}
		$salt = function_exists( 'wp_salt' ) ? wp_salt( 'auth' ) : 'kcts-local-salt';
		return hash( 'sha256', $secret . '|' . $salt );
	}

	/**
	 * Resolve client IP address safely.
	 *
	 * Uses REMOTE_ADDR by default so attackers cannot spoof headers.
	 * Optionally honors CF-Connecting-IP when explicitly enabled by the merchant.
	 *
	 * @return string
	 */
	public static function get_client_ip() {
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? trim( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) : '';
		$ip     = filter_var( $remote, FILTER_VALIDATE_IP ) ? $remote : '0.0.0.0';

		if ( (int) self::get( 'trust_cf_ip_header', 0 ) === 1 && ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) {
			$cf_ip = trim( sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) );
			if ( filter_var( $cf_ip, FILTER_VALIDATE_IP ) ) {
				$ip = $cf_ip;
			}
		}

		/**
		 * Filter the resolved client IP address used for rate limiting and hashing.
		 *
		 * @param string $ip Resolved IP address.
		 */
		$filtered = apply_filters( 'kcts_client_ip', $ip );
		return is_string( $filtered ) && filter_var( $filtered, FILTER_VALIDATE_IP ) ? $filtered : $ip;
	}

	/**
	 * Hash an IP address with the site secret so raw IPs are never stored in logs.
	 *
	 * @param string $ip Optional raw IP; defaults to current client IP.
	 * @return string 16-char hex digest prefix.
	 */
	public static function hash_ip( $ip = '' ) {
		if ( '' === $ip ) {
			$ip = self::get_client_ip();
		}
		return substr( hash_hmac( 'sha256', $ip, self::get_hmac_secret() ), 0, 16 );
	}

	/**
	 * Compute a soft network prefix hash (/24 for IPv4, /48 for IPv6) to tolerate mobile IP hops.
	 *
	 * @param string $ip Optional raw IP.
	 * @return string 12-char hex digest.
	 */
	public static function soft_ip_hash( $ip = '' ) {
		if ( '' === $ip ) {
			$ip = self::get_client_ip();
		}
		$prefix = $ip;
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			$parts = explode( '.', $ip );
			if ( count( $parts ) === 4 ) {
				$prefix = $parts[0] . '.' . $parts[1] . '.' . $parts[2] . '.0/24';
			}
		} elseif ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			$packed = inet_pton( $ip );
			if ( false !== $packed ) {
				$prefix = bin2hex( substr( $packed, 0, 6 ) ) . '::/48';
			}
		}
		return substr( hash_hmac( 'sha256', $prefix, self::get_hmac_secret() ), 0, 12 );
	}

	/**
	 * Hash User-Agent header.
	 *
	 * @param string $ua Optional UA string.
	 * @return string 12-char hex digest.
	 */
	public static function ua_hash( $ua = null ) {
		if ( null === $ua ) {
			$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? trim( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) ) : '';
		}
		return substr( hash_hmac( 'sha256', strtolower( (string) $ua ), self::get_hmac_secret() ), 0, 12 );
	}

	/**
	 * Extract email domain from an email address.
	 *
	 * @param string $email Raw email.
	 * @return string Lowercase domain or empty string.
	 */
	public static function email_domain( $email ) {
		$clean = strtolower( trim( (string) $email ) );
		$pos   = strrpos( $clean, '@' );
		if ( false === $pos ) {
			return '';
		}
		return substr( $clean, $pos + 1 );
	}

	/**
	 * Built-in disposable / throwaway email domains (excludes mainstream consumer mail providers).
	 *
	 * @return array<int, string>
	 */
	public static function built_in_disposable_domains() {
		return array(
			'0-mail.com',
			'10minutemail.com',
			'10minutemail.net',
			'20minutemail.com',
			'33mail.com',
			'anonbox.net',
			'binkmail.com',
			'burnermail.io',
			'byom.de',
			'crazymailing.com',
			'discard.email',
			'dispostable.com',
			'dodgeit.com',
			'dropmail.me',
			'emailondeck.com',
			'fakeinbox.com',
			'fakemail.net',
			'fakemailgenerator.com',
			'getairmail.com',
			'getnada.com',
			'grr.la',
			'guerrillamail.biz',
			'guerrillamail.com',
			'guerrillamail.de',
			'guerrillamail.info',
			'guerrillamail.net',
			'guerrillamail.org',
			'harakirimail.com',
			'inboxbear.com',
			'jetable.org',
			'kasmail.com',
			'mail-temp.com',
			'mailcatch.com',
			'maildrop.cc',
			'mailforspam.com',
			'mailinator.com',
			'mailinator.net',
			'mailnesia.com',
			'mailnull.com',
			'mailsac.com',
			'mailtemp.info',
			'mintemail.com',
			'moakt.com',
			'mohmal.com',
			'mytemp.email',
			'nada.email',
			'nowmymail.com',
			'objectmail.com',
			'oneoffmail.com',
			'sharklasers.com',
			'spam4.me',
			'spambox.us',
			'spamex.com',
			'spamgourmet.com',
			'temp-mail.io',
			'temp-mail.org',
			'tempail.com',
			'tempinbox.com',
			'tempmail.com',
			'tempmail.net',
			'tempmail.plus',
			'throwawaymail.com',
			'trashmail.com',
			'trashmail.de',
			'trashmail.me',
			'trashmail.net',
			'wegwerfmail.de',
			'yopmail.com',
			'yopmail.fr',
			'yopmail.net',
		);
	}

	/**
	 * Check whether an email matches built-in disposable domains or merchant custom blocked domains.
	 *
	 * @param string $email Candidate billing email.
	 * @return bool
	 */
	public static function is_blocked_email_domain( $email ) {
		$domain = self::email_domain( $email );
		if ( '' === $domain ) {
			return false;
		}

		$custom_raw = (string) self::get( 'custom_blocked_domains', '' );
		if ( '' !== trim( $custom_raw ) ) {
			$lines = preg_split( '/[\r\n,;]+/', strtolower( $custom_raw ) );
			if ( is_array( $lines ) ) {
				foreach ( $lines as $line ) {
					$rule = ltrim( trim( $line ), '@.' );
					if ( '' === $rule ) {
						continue;
					}
					if ( $domain === $rule || str_ends_with( $domain, '.' . $rule ) ) {
						return true;
					}
				}
			}
		}

		if ( (int) self::get( 'block_disposable_emails', 1 ) === 1 ) {
			foreach ( self::built_in_disposable_domains() as $disposable ) {
				if ( $domain === $disposable || str_ends_with( $domain, '.' . $disposable ) ) {
					return true;
				}
			}
		}

		return false;
	}

	/**
	 * Check whether Cloudflare Turnstile secret key is configured.
	 *
	 * @return bool
	 */
	public static function has_turnstile() {
		return '' !== trim( (string) self::get( 'turnstile_secret_key', '' ) );
	}

	/**
	 * Compute live Checkout Security Readiness items for the admin dashboard.
	 *
	 * @return array<int, array<string, string>>
	 */
	public static function get_readiness_checks() {
		$settings    = self::all();
		$wc_rl       = (string) get_option( 'woocommerce_feature_rate_limit_checkout_enabled', 'no' );
		$is_active   = 'active' === ( $settings['mode'] ?? 'active' );
		$has_webhook = '' !== trim( (string) ( $settings['webhook_url'] ?? '' ) );
		$has_email   = is_email( (string) ( $settings['alert_email'] ?? '' ) );

		return array(
			array(
				'key'    => 'mode',
				'label'  => __( 'Operating Mode', 'kintlora-card-testing-shield' ),
				'status' => $is_active ? 'ok' : 'warn',
				'value'  => $is_active ? __( 'Active Shield (blocking bots)', 'kintlora-card-testing-shield' ) : __( 'Monitor Only (dry-run logging)', 'kintlora-card-testing-shield' ),
			),
			array(
				'key'    => 'store_api',
				'label'  => __( 'WooCommerce Store API Shield', 'kintlora-card-testing-shield' ),
				'status' => (int) $settings['enable_store_api_guard'] === 1 ? 'ok' : 'warn',
				'value'  => (int) $settings['enable_store_api_guard'] === 1 ? __( 'Enabled (checkout & batch routes)', 'kintlora-card-testing-shield' ) : __( 'Disabled', 'kintlora-card-testing-shield' ),
			),
			array(
				'key'    => 'classic',
				'label'  => __( 'Classic Checkout Shield & Honeypot', 'kintlora-card-testing-shield' ),
				'status' => (int) $settings['enable_classic_guard'] === 1 ? 'ok' : 'warn',
				'value'  => (int) $settings['enable_classic_guard'] === 1 ? __( 'Enabled', 'kintlora-card-testing-shield' ) : __( 'Disabled', 'kintlora-card-testing-shield' ),
			),
			array(
				'key'    => 'wc_rate_limit',
				'label'  => __( 'WooCommerce Native Rate Limit Checkout', 'kintlora-card-testing-shield' ),
				'status' => 'yes' === $wc_rl ? 'ok' : 'warn',
				'value'  => 'yes' === $wc_rl ? __( 'Enabled in WooCommerce Features', 'kintlora-card-testing-shield' ) : __( 'Off (recommended: enable in WooCommerce → Settings → Advanced → Features)', 'kintlora-card-testing-shield' ),
			),
			array(
				'key'    => 'alerts',
				'label'  => __( 'Emergency Circuit Breaker Alerts', 'kintlora-card-testing-shield' ),
				'status' => ( $has_email || $has_webhook ) ? 'ok' : 'warn',
				'value'  => $has_webhook
					? __( 'Email + Webhook configured', 'kintlora-card-testing-shield' )
					: ( $has_email ? __( 'Email alert configured', 'kintlora-card-testing-shield' ) : __( 'No alert email or webhook set', 'kintlora-card-testing-shield' ) ),
			),
			array(
				'key'    => 'turnstile',
				'label'  => __( 'Cloudflare Turnstile (Optional Escalation)', 'kintlora-card-testing-shield' ),
				'status' => self::has_turnstile() ? 'ok' : 'neutral',
				'value'  => self::has_turnstile() ? __( 'Configured for Emergency Shield escalation', 'kintlora-card-testing-shield' ) : __( 'Optional — leave empty for zero-CAPTCHA protection', 'kintlora-card-testing-shield' ),
			),
		);
	}
}
