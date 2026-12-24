<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Payment failure velocity tracker & global store-wide Emergency Circuit Breaker.
 *
 * Detects both single-IP bursts and distributed rotating-IP card-testing swarms
 * by tracking rolling failure timestamps across IP, billing email, and global store scope.
 */
class KCTS_Velocity {

	const GLOBAL_KEY         = 'kcts_global_fails';
	const EMERGENCY_KEY      = 'kcts_emergency_until';
	const EMERGENCY_INFO_KEY = 'kcts_emergency_info';
	const ALERT_COOLDOWN_KEY = 'kcts_alert_sent_cooldown';

	/**
	 * Wire WooCommerce failure hooks.
	 */
	public static function init() {
		add_action( 'woocommerce_order_status_failed', array( __CLASS__, 'handle_failed_order' ), 10, 2 );
		add_action( 'woocommerce_checkout_order_exception', array( __CLASS__, 'handle_checkout_exception' ), 10, 1 );
	}

	/**
	 * Prune old timestamps and append a new one.
	 *
	 * @param array<int, int> $timestamps     Existing timestamps.
	 * @param int             $window_seconds Window length in seconds.
	 * @param int|null        $now            Current timestamp override.
	 * @return array<int, int>
	 */
	public static function append_sliding_window( array $timestamps, $window_seconds, $now = null ) {
		$current = null === $now ? time() : (int) $now;
		$cutoff  = $current - max( 60, (int) $window_seconds );
		$kept    = array();
		foreach ( $timestamps as $ts ) {
			$t = (int) $ts;
			if ( $t >= $cutoff && $t <= $current + 5 ) {
				$kept[] = $t;
			}
		}
		$kept[] = $current;
		if ( count( $kept ) > 200 ) {
			$kept = array_slice( $kept, -200 );
		}
		return $kept;
	}

	/**
	 * Record a payment failure event across IP, email, and global store windows.
	 *
	 * @param array<string, mixed> $context Failure metadata (ip_hash, email_domain, order_id, reason, channel).
	 * @return array{ip_count: int, global_count: int, ip_blocked: bool, emergency_triggered: bool}
	 */
	public static function record_failure( array $context = array() ) {
		$ip_hash      = (string) ( $context['ip_hash'] ?? KCTS_Settings::hash_ip() );
		$email_domain = (string) ( $context['email_domain'] ?? '' );
		$order_id     = absint( $context['order_id'] ?? 0 );
		$channel      = (string) ( $context['channel'] ?? 'order_failure' );
		$reason       = (string) ( $context['reason'] ?? 'payment_failed' );

		$ip_limit     = max( 2, absint( KCTS_Settings::get( 'ip_fail_limit', 4 ) ) );
		$ip_window    = max( 1, absint( KCTS_Settings::get( 'ip_fail_window_min', 10 ) ) ) * MINUTE_IN_SECONDS;
		$ip_block_ttl = max( 1, absint( KCTS_Settings::get( 'ip_block_duration_min', 20 ) ) ) * MINUTE_IN_SECONDS;

		$global_limit  = max( 3, absint( KCTS_Settings::get( 'global_fail_limit', 10 ) ) );
		$global_window = max( 1, absint( KCTS_Settings::get( 'global_fail_window_min', 5 ) ) ) * MINUTE_IN_SECONDS;

		// 1. Per-IP sliding window.
		$ip_key   = 'kcts_ip_fails_' . $ip_hash;
		$ip_list  = get_transient( $ip_key );
		$ip_list  = is_array( $ip_list ) ? $ip_list : array();
		$ip_list  = self::append_sliding_window( $ip_list, $ip_window );
		$ip_count = count( $ip_list );
		set_transient( $ip_key, $ip_list, $ip_window + 60 );

		$ip_blocked = false;
		if ( $ip_count >= $ip_limit ) {
			set_transient( 'kcts_ip_block_' . $ip_hash, time() + $ip_block_ttl, $ip_block_ttl );
			$ip_blocked = true;
		}

		// 2. Global store-wide sliding window (catches rotating residential IP swarms).
		$g_list       = get_transient( self::GLOBAL_KEY );
		$g_list       = is_array( $g_list ) ? $g_list : array();
		$g_list       = self::append_sliding_window( $g_list, $global_window );
		$global_count = count( $g_list );
		set_transient( self::GLOBAL_KEY, $g_list, $global_window + 60 );

		KCTS_Logger::log(
			array(
				'event_type'   => 'payment_failed',
				'reason_code'  => sanitize_key( $reason ),
				'channel'      => $channel,
				'ip_hash'      => $ip_hash,
				'email_domain' => $email_domain,
				'order_id'     => $order_id ?: null,
				'route'        => $channel,
				'details'      => array(
					'ip_count'     => $ip_count,
					'global_count' => $global_count,
					'ip_blocked'   => $ip_blocked,
				),
			)
		);

		$emergency_triggered = false;
		if ( $global_count >= $global_limit ) {
			$emergency_triggered = self::activate_emergency( 'global_failure_spike', $global_count );
		}

		return array(
			'ip_count'            => $ip_count,
			'global_count'        => $global_count,
			'ip_blocked'          => $ip_blocked,
			'emergency_triggered' => $emergency_triggered,
		);
	}

	/**
	 * WooCommerce failed order listener.
	 *
	 * @param int           $order_id Order ID.
	 * @param WC_Order|null $order    Order object.
	 */
	public static function handle_failed_order( $order_id, $order = null ) {
		if ( ! $order instanceof WC_Order && function_exists( 'wc_get_order' ) ) {
			$order = wc_get_order( $order_id );
		}
		$email_domain = '';
		$ip_hash      = KCTS_Settings::hash_ip();
		if ( $order instanceof WC_Order ) {
			$email_domain = KCTS_Settings::email_domain( $order->get_billing_email() );
			$order_ip     = (string) $order->get_customer_ip_address();
			if ( '' !== $order_ip && filter_var( $order_ip, FILTER_VALIDATE_IP ) ) {
				$ip_hash = KCTS_Settings::hash_ip( $order_ip );
			}
		}

		self::record_failure(
			array(
				'ip_hash'      => $ip_hash,
				'email_domain' => $email_domain,
				'order_id'     => (int) $order_id,
				'channel'      => 'order_failure',
				'reason'       => 'order_status_failed',
			)
		);
	}

	/**
	 * WooCommerce checkout exception listener.
	 *
	 * @param WC_Order|mixed $order Order object if passed.
	 */
	public static function handle_checkout_exception( $order = null ) {
		$order_id     = 0;
		$email_domain = '';
		if ( $order instanceof WC_Order ) {
			$order_id     = (int) $order->get_id();
			$email_domain = KCTS_Settings::email_domain( $order->get_billing_email() );
		}

		self::record_failure(
			array(
				'ip_hash'      => KCTS_Settings::hash_ip(),
				'email_domain' => $email_domain,
				'order_id'     => $order_id,
				'channel'      => 'checkout_exception',
				'reason'       => 'checkout_exception',
			)
		);
	}

	/**
	 * Check whether an IP hash is currently under velocity block.
	 *
	 * @param string $ip_hash Optional IP hash.
	 * @return bool
	 */
	public static function is_ip_blocked( $ip_hash = '' ) {
		if ( '' === $ip_hash ) {
			$ip_hash = KCTS_Settings::hash_ip();
		}
		$until = (int) get_transient( 'kcts_ip_block_' . $ip_hash );
		return $until > time();
	}

	/**
	 * Check whether global Emergency Shield is currently active.
	 *
	 * @return bool
	 */
	public static function is_emergency_active() {
		return self::get_emergency_remaining_seconds() > 0;
	}

	/**
	 * Seconds remaining in Emergency Shield window.
	 *
	 * @return int
	 */
	public static function get_emergency_remaining_seconds() {
		$until = (int) get_transient( self::EMERGENCY_KEY );
		$rem   = $until - time();
		return $rem > 0 ? $rem : 0;
	}

	/**
	 * Activate global Emergency Shield and dispatch rate-limited alerts.
	 *
	 * @param string $reason Trigger reason.
	 * @param int    $count  Observed failure count.
	 * @return bool True if newly activated (false if already active).
	 */
	public static function activate_emergency( $reason = 'global_failure_spike', $count = 0 ) {
		$was_active = self::is_emergency_active();
		$duration   = max( 5, absint( KCTS_Settings::get( 'emergency_duration_min', 30 ) ) ) * MINUTE_IN_SECONDS;
		$until      = time() + $duration;

		set_transient( self::EMERGENCY_KEY, $until, $duration );
		set_transient(
			self::EMERGENCY_INFO_KEY,
			array(
				'reason'       => sanitize_key( $reason ),
				'count'        => (int) $count,
				'triggered_at' => gmdate( 'Y-m-d H:i:s' ),
				'until'        => $until,
			),
			$duration
		);

		if ( ! $was_active ) {
			KCTS_Logger::log(
				array(
					'event_type'  => 'emergency_triggered',
					'reason_code' => sanitize_key( $reason ),
					'channel'     => 'system',
					'route'       => 'circuit_breaker',
					'details'     => array(
						'failure_count' => (int) $count,
						'duration_min'  => (int) ( $duration / MINUTE_IN_SECONDS ),
					),
				)
			);
			self::send_alert( $reason, $count, (int) ( $duration / MINUTE_IN_SECONDS ) );
			return true;
		}

		return false;
	}

	/**
	 * Manually reset Emergency Shield and clear global failure window.
	 */
	public static function reset_emergency() {
		delete_transient( self::EMERGENCY_KEY );
		delete_transient( self::EMERGENCY_INFO_KEY );
		delete_transient( self::GLOBAL_KEY );
		delete_transient( self::ALERT_COOLDOWN_KEY );
	}

	/**
	 * Send rate-limited email and optional Slack/Discord webhook alert.
	 *
	 * @param string $reason       Trigger reason.
	 * @param int    $count        Failure count.
	 * @param int    $duration_min Emergency duration in minutes.
	 */
	public static function send_alert( $reason, $count, $duration_min ) {
		if ( get_transient( self::ALERT_COOLDOWN_KEY ) ) {
			return;
		}
		set_transient( self::ALERT_COOLDOWN_KEY, 1, 15 * MINUTE_IN_SECONDS );

		$site_name = wp_specialchars_decode( (string) get_option( 'blogname', 'WooCommerce Store' ), ENT_QUOTES );
		$mode      = (string) KCTS_Settings::get( 'mode', 'active' );
		$action    = (string) KCTS_Settings::get( 'emergency_action', 'strict_proof_or_turnstile' );
		$admin_url = admin_url( 'admin.php?page=kintlora-card-testing-shield' );

		$subject = sprintf( '[Kintlora Card Testing Shield] Emergency Shield triggered on %s', $site_name );
		$body    = implode(
			"\n",
			array(
				sprintf( 'Kintlora Card Testing Shield detected a payment failure spike on %s.', $site_name ),
				'',
				sprintf( 'Reason: %s', $reason ),
				sprintf( 'Failed attempts recorded: %d', (int) $count ),
				sprintf( 'Emergency Shield duration: %d minutes', (int) $duration_min ),
				sprintf( 'Operating mode: %s', $mode ),
				sprintf( 'Emergency policy: %s', $action ),
				'',
				'Check Stripe/PayPal/WooPayments activity and inspect blocked events here:',
				$admin_url,
			)
		);

		$alert_email = sanitize_email( (string) KCTS_Settings::get( 'alert_email', '' ) );
		if ( is_email( $alert_email ) ) {
			wp_mail( $alert_email, $subject, $body );
		}

		$webhook_url = KCTS_Settings::sanitize_webhook_url( (string) KCTS_Settings::get( 'webhook_url', '' ) );
		if ( '' !== $webhook_url ) {
			$payload = array(
				'text'    => $subject . "\n" . sprintf( '%d failures recorded. Emergency Shield active for %d min (%s).', (int) $count, (int) $duration_min, $admin_url ),
				'content' => $subject . "\n" . sprintf( '%d failures recorded. Emergency Shield active for %d min (%s).', (int) $count, (int) $duration_min, $admin_url ),
			);
			wp_safe_remote_post(
				$webhook_url,
				array(
					'timeout'            => 5,
					'blocking'           => false,
					'reject_unsafe_urls' => true,
					'headers'            => array( 'Content-Type' => 'application/json' ),
					'body'               => wp_json_encode( $payload ),
				)
			);
		}
	}
}
