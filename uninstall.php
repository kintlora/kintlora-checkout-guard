<?php
/**
 * Uninstall cleanup for Kintlora Card Testing Shield for WooCommerce.
 */
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'kcts_settings' );
delete_option( 'kcts_hmac_secret' );
delete_option( 'kcts_db_version' );
delete_transient( 'kcts_global_fails' );
delete_transient( 'kcts_emergency_until' );
delete_transient( 'kcts_emergency_info' );
delete_transient( 'kcts_alert_sent_cooldown' );
wp_clear_scheduled_hook( 'kcts_daily_log_cleanup' );

global $wpdb;
$kcts_table = $wpdb->prefix . 'kcts_events';
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $kcts_table ) );
