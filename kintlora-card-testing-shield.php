<?php
/**
 * Plugin Name:       Kintlora Card Testing Shield for WooCommerce
 * Description:       Stop WooCommerce card testing, Store API bots, and fake orders without CAPTCHAs. Cache-safe proof tokens, global failure circuit breaker, and attack alerts.
 * Version:           0.1.0
 * Requires at least: 6.4
 * Requires PHP:      8.0
 * WC requires at least: 8.0
 * WC tested up to:   11.3
 * Author:            Kintlora
 * Author URI:        https://kintlora.com
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       kintlora-card-testing-shield
 * Requires Plugins:  woocommerce
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'KCTS_VERSION', '0.1.0' );
define( 'KCTS_PLUGIN_FILE', __FILE__ );
define( 'KCTS_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'KCTS_PLUGIN_URL', plugin_dir_url( __FILE__ ) );

require_once KCTS_PLUGIN_DIR . 'includes/class-kcts-settings.php';
require_once KCTS_PLUGIN_DIR . 'includes/class-kcts-logger.php';
require_once KCTS_PLUGIN_DIR . 'includes/class-kcts-proof.php';
require_once KCTS_PLUGIN_DIR . 'includes/class-kcts-velocity.php';
require_once KCTS_PLUGIN_DIR . 'includes/class-kcts-guard.php';
require_once KCTS_PLUGIN_DIR . 'admin/class-kcts-admin.php';

register_activation_hook( __FILE__, array( 'KCTS_Plugin', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'KCTS_Plugin', 'deactivate' ) );

// Declare WooCommerce High-Performance Order Storage (HPOS) compatibility.
add_action(
	'before_woocommerce_init',
	function () {
		if ( class_exists( \Automattic\WooCommerce\Utilities\FeaturesUtil::class ) ) {
			\Automattic\WooCommerce\Utilities\FeaturesUtil::declare_compatibility( 'custom_order_tables', __FILE__, true );
		}
	}
);

/**
 * Main plugin lifecycle bootstrapper.
 */
class KCTS_Plugin {

	/**
	 * Run on plugin activation.
	 */
	public static function activate() {
		KCTS_Settings::ensure_defaults();
		KCTS_Logger::create_table();
		KCTS_Logger::schedule_cleanup();
	}

	/**
	 * Run on plugin deactivation.
	 */
	public static function deactivate() {
		wp_clear_scheduled_hook( KCTS_Logger::CRON_HOOK );
	}
}

add_action(
	'plugins_loaded',
	function () {
		if ( ! class_exists( 'WooCommerce' ) ) {
			return;
		}
		add_action( 'init', array( 'KCTS_Logger', 'maybe_upgrade' ) );
		KCTS_Logger::init_privacy_hooks();
		KCTS_Proof::init();
		KCTS_Velocity::init();
		KCTS_Guard::init();
		if ( is_admin() ) {
			KCTS_Admin::init();
		}
	}
);
