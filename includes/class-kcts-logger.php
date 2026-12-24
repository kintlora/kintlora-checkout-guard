<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Append-only local event log table, 7d/30d stats, retention cleanup, CSV export, and privacy hooks.
 */
class KCTS_Logger {

	const DB_VERSION = '1';
	const CRON_HOOK  = 'kcts_daily_log_cleanup';

	/**
	 * Full table name with WordPress prefix.
	 *
	 * @return string
	 */
	public static function table_name() {
		global $wpdb;
		return $wpdb->prefix . 'kcts_events';
	}

	/**
	 * Create or upgrade the events table.
	 */
	public static function create_table() {
		global $wpdb;
		$table   = self::table_name();
		$charset = $wpdb->get_charset_collate();

		$sql = "CREATE TABLE {$table} (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			event_type VARCHAR(32) NOT NULL,
			reason_code VARCHAR(48) NOT NULL,
			channel VARCHAR(24) NOT NULL DEFAULT 'store_api',
			ip_hash VARCHAR(32) NOT NULL DEFAULT '',
			email_domain VARCHAR(128) NOT NULL DEFAULT '',
			order_id BIGINT UNSIGNED DEFAULT NULL,
			route VARCHAR(191) NOT NULL DEFAULT '',
			details_json LONGTEXT NOT NULL,
			created_at DATETIME NOT NULL,
			PRIMARY KEY  (id),
			KEY idx_event_created (event_type, created_at),
			KEY idx_reason_code (reason_code),
			KEY idx_ip_hash (ip_hash),
			KEY idx_created_at (created_at)
		) {$charset};";

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		dbDelta( $sql );
		update_option( 'kcts_db_version', self::DB_VERSION );
	}

	/**
	 * Lazily run DB upgrade if needed.
	 */
	public static function maybe_upgrade() {
		if ( get_option( 'kcts_db_version', '' ) !== self::DB_VERSION ) {
			self::create_table();
		}
		self::schedule_cleanup();
	}

	/**
	 * Schedule daily retention cleanup event.
	 */
	public static function schedule_cleanup() {
		add_action( self::CRON_HOOK, array( __CLASS__, 'cleanup_old_events' ) );
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK );
		}
	}

	/**
	 * Register WordPress GDPR privacy exporter notice (no raw PII is retained).
	 */
	public static function init_privacy_hooks() {
		add_action( self::CRON_HOOK, array( __CLASS__, 'cleanup_old_events' ) );
		add_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'register_privacy_exporter' ) );
	}

	/**
	 * Register exporter disclosing zero raw IPs or emails are stored.
	 *
	 * @param array<string, mixed> $exporters Existing exporters.
	 * @return array<string, mixed>
	 */
	public static function register_privacy_exporter( $exporters ) {
		$exporters['kintlora-card-testing-shield'] = array(
			'exporter_friendly_name' => __( 'Kintlora Card Testing Shield for WooCommerce', 'kintlora-card-testing-shield' ),
			'callback'               => static function () {
				return array(
					'data' => array(),
					'done' => true,
				);
			},
		);
		return $exporters;
	}

	/**
	 * Write a security event record (stores hashed IPs and domain-only metadata).
	 *
	 * @param array<string, mixed> $entry Event fields.
	 */
	public static function log( array $entry ) {
		global $wpdb;
		if ( ! isset( $wpdb ) ) {
			return;
		}
		$table = self::table_name();

		$details = isset( $entry['details'] ) && is_array( $entry['details'] ) ? $entry['details'] : array();
		unset( $details['email'], $details['billing_email'], $details['ip'], $details['card'], $details['payment_data'] );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->insert(
			$table,
			array(
				'event_type'   => sanitize_key( (string) ( $entry['event_type'] ?? 'blocked' ) ),
				'reason_code'  => sanitize_key( (string) ( $entry['reason_code'] ?? 'unknown' ) ),
				'channel'      => sanitize_key( (string) ( $entry['channel'] ?? 'store_api' ) ),
				'ip_hash'      => substr( sanitize_text_field( (string) ( $entry['ip_hash'] ?? KCTS_Settings::hash_ip() ) ), 0, 32 ),
				'email_domain' => substr( strtolower( sanitize_text_field( (string) ( $entry['email_domain'] ?? '' ) ) ), 0, 128 ),
				'order_id'     => ! empty( $entry['order_id'] ) ? absint( $entry['order_id'] ) : null,
				'route'        => substr( sanitize_text_field( (string) ( $entry['route'] ?? '' ) ), 0, 191 ),
				'details_json' => wp_json_encode( $details, JSON_UNESCAPED_SLASHES ),
				'created_at'   => current_time( 'mysql', true ),
			),
			array( '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s' )
		);
	}

	/**
	 * Fetch summary counts for the last N days.
	 *
	 * @param int $days Number of days.
	 * @return array<string, int>
	 */
	public static function get_stats( $days = 30 ) {
		global $wpdb;
		$table = self::table_name();
		$days  = max( 1, min( 365, absint( $days ) ) );
		$since = gmdate( 'Y-m-d H:i:s', time() - ( $days * DAY_IN_SECONDS ) );

		$stats = array(
			'blocked'             => 0,
			'monitored'           => 0,
			'payment_failed'      => 0,
			'emergency_triggered' => 0,
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT event_type, COUNT(*) AS cnt FROM %i WHERE created_at >= %s GROUP BY event_type',
				$table,
				$since
			),
			ARRAY_A
		);

		if ( is_array( $rows ) ) {
			foreach ( $rows as $row ) {
				$type = (string) ( $row['event_type'] ?? '' );
				if ( array_key_exists( $type, $stats ) ) {
					$stats[ $type ] = (int) $row['cnt'];
				}
			}
		}

		return $stats;
	}

	/**
	 * Fetch recent log events.
	 *
	 * @param int $limit Max rows.
	 * @return array<int, array<string, mixed>>
	 */
	public static function get_recent( $limit = 50 ) {
		global $wpdb;
		$table = self::table_name();
		$limit = max( 1, min( 500, absint( $limit ) ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT id, event_type, reason_code, channel, ip_hash, email_domain, order_id, route, details_json, created_at FROM %i ORDER BY id DESC LIMIT %d',
				$table,
				$limit
			),
			ARRAY_A
		);

		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Prune old log events beyond configured retention window.
	 */
	public static function cleanup_old_events() {
		global $wpdb;
		$table          = self::table_name();
		$retention_days = max( 7, min( 365, absint( KCTS_Settings::get( 'log_retention_days', 30 ) ) ) );
		$cutoff         = gmdate( 'Y-m-d H:i:s', time() - ( $retention_days * DAY_IN_SECONDS ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE created_at < %s',
				$table,
				$cutoff
			)
		);
	}

	/**
	 * Escape a CSV cell against formula injection.
	 *
	 * @param mixed $value Cell value.
	 * @return string
	 */
	public static function csv_cell( $value ) {
		$s = (string) $value;
		if ( '' !== $s && in_array( $s[0], array( '=', '+', '-', '@' ), true ) ) {
			$s = "'" . $s;
		}
		return '"' . str_replace( '"', '""', $s ) . '"';
	}
}
