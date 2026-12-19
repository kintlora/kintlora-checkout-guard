<?php
/**
 * Plugin Name:       Kintlora Checkout Guard – Stop Card Testing, Store API Bots & Fake Orders for WooCommerce
 * Plugin URI:        https://kintlora.com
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
 * Text Domain:       kintlora-checkout-guard
 * Requires Plugins:  woocommerce
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'KCG_VERSION', '0.1.0' );
define( 'KCG_PLUGIN_FILE', __FILE__ );
define( 'KCG_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'KCG_PLUGIN_URL', plugin_dir_url( __FILE__ ) );

require_once KCG_PLUGIN_DIR . 'includes/class-kcg-settings.php';
require_once KCG_PLUGIN_DIR . 'includes/class-kcg-logger.php';
require_once KCG_PLUGIN_DIR . 'includes/class-kcg-proof.php';
require_once KCG_PLUGIN_DIR . 'includes/class-kcg-velocity.php';
require_once KCG_PLUGIN_DIR . 'includes/class-kcg-guard.php';
require_once KCG_PLUGIN_DIR . 'admin/class-kcg-admin.php';

register_activation_hook( __FILE__, array( 'KCG_Plugin', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'KCG_Plugin', 'deactivate' ) );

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
class KCG_Plugin {

	/**
	 * Run on plugin activation.
	 */
	public static function activate() {
		KCG_Settings::ensure_defaults();
		KCG_Logger::create_table();
		KCG_Logger::schedule_cleanup();
	}

	/**
	 * Run on plugin deactivation.
	 */
	public static function deactivate() {
		wp_clear_scheduled_hook( KCG_Logger::CRON_HOOK );
	}
}

add_action(
	'plugins_loaded',
	function () {
		if ( ! class_exists( 'WooCommerce' ) ) {
			return;
		}
		add_action( 'init', array( 'KCG_Logger', 'maybe_upgrade' ) );
		KCG_Logger::init_privacy_hooks();
		KCG_Proof::init();
		KCG_Velocity::init();
		KCG_Guard::init();
		if ( is_admin() ) {
			KCG_Admin::init();
		}
	}
);
