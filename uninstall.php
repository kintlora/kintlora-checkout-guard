<?php
/**
 * Uninstall cleanup for Kintlora Checkout Guard.
 */
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'kcg_settings' );
delete_option( 'kcg_hmac_secret' );
delete_option( 'kcg_db_version' );
wp_clear_scheduled_hook( 'kcg_daily_log_cleanup' );

global $wpdb;
$kcg_table = $wpdb->prefix . 'kcg_events';
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $kcg_table ) );
