<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * WooCommerce -> Card Testing Shield admin dashboard, readiness checks, settings, and attack log CSV export.
 */
class KCTS_Admin {

	/**
	 * Wire admin hooks.
	 */
	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'register_menu' ), 70 );
		add_action( 'admin_post_kcts_save_settings', array( __CLASS__, 'handle_save' ) );
		add_action( 'admin_post_kcts_reset_emergency', array( __CLASS__, 'handle_reset_emergency' ) );
		add_action( 'admin_post_kcts_export_csv', array( __CLASS__, 'handle_csv_export' ) );
	}

	/**
	 * Add submenu under WooCommerce.
	 */
	public static function register_menu() {
		add_submenu_page(
			'woocommerce',
			__( 'Kintlora Card Testing Shield', 'kintlora-card-testing-shield' ),
			__( 'Card Testing Shield', 'kintlora-card-testing-shield' ),
			'manage_woocommerce',
			'kintlora-card-testing-shield',
			array( __CLASS__, 'render_page' )
		);
	}

	/**
	 * Save plugin settings.
	 */
	public static function handle_save() {
		if ( ! current_user_can( 'manage_woocommerce' ) ) {
			wp_die( esc_html__( 'Unauthorized.', 'kintlora-card-testing-shield' ) );
		}
		check_admin_referer( 'kcts_save_settings_nonce' );

		$post_str = static function ( $key, $default = '' ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified via check_admin_referer() above.
			return isset( $_POST[ $key ] ) ? sanitize_text_field( wp_unslash( $_POST[ $key ] ) ) : (string) $default;
		};
		$post_textarea = static function ( $key ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified via check_admin_referer() above.
			return isset( $_POST[ $key ] ) ? sanitize_textarea_field( wp_unslash( $_POST[ $key ] ) ) : '';
		};
		$post_bool = static function ( $key ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified via check_admin_referer() above.
			return isset( $_POST[ $key ] ) && '' !== sanitize_text_field( wp_unslash( $_POST[ $key ] ) ) ? 1 : 0;
		};

		$mode = $post_str( 'mode', 'active' );
		if ( ! in_array( $mode, array( 'active', 'monitor' ), true ) ) {
			$mode = 'active';
		}
		$emergency_action = $post_str( 'emergency_action', 'strict_proof_or_turnstile' );
		if ( ! in_array( $emergency_action, array( 'strict_proof_or_turnstile', 'pause_guest_checkout' ), true ) ) {
			$emergency_action = 'strict_proof_or_turnstile';
		}

		$existing   = KCTS_Settings::all();
		$active_tab = sanitize_key( $post_str( 'active_tab', 'shield' ) );
		if ( ! in_array( $active_tab, array( 'shield', 'rules', 'logs' ), true ) ) {
			$active_tab = 'shield';
		}

		$redirect_args = array(
			'page'    => 'kintlora-card-testing-shield',
			'tab'     => $active_tab,
			'updated' => '1',
		);

		$updated = $existing;
		if ( 'shield' === $active_tab ) {
			$updated['mode']                   = $mode;
			$updated['enable_store_api_guard'] = $post_bool( 'enable_store_api_guard' );
			$updated['enable_classic_guard']   = $post_bool( 'enable_classic_guard' );
			$updated['exempt_logged_in']       = $post_bool( 'exempt_logged_in' );
			$updated['trust_cf_ip_header']     = $post_bool( 'trust_cf_ip_header' );
			$updated['min_dwell_seconds']      = max( 0, min( 30, absint( $post_str( 'min_dwell_seconds', '3' ) ) ) );
			$updated['ip_fail_limit']          = max( 2, min( 50, absint( $post_str( 'ip_fail_limit', '4' ) ) ) );
			$updated['ip_fail_window_min']     = max( 1, min( 120, absint( $post_str( 'ip_fail_window_min', '10' ) ) ) );
			$updated['ip_block_duration_min']  = max( 1, min( 1440, absint( $post_str( 'ip_block_duration_min', '20' ) ) ) );
			$updated['global_fail_limit']      = max( 3, min( 200, absint( $post_str( 'global_fail_limit', '10' ) ) ) );
			$updated['global_fail_window_min'] = max( 1, min( 60, absint( $post_str( 'global_fail_window_min', '5' ) ) ) );
			$updated['emergency_duration_min'] = max( 5, min( 720, absint( $post_str( 'emergency_duration_min', '30' ) ) ) );
			$updated['emergency_action']       = $emergency_action;
		} elseif ( 'rules' === $active_tab ) {
			$raw_webhook = trim( $post_str( 'webhook_url', '' ) );
			$webhook_url = KCTS_Settings::sanitize_webhook_url( $raw_webhook );
			if ( '' !== $raw_webhook && '' === $webhook_url ) {
				$redirect_args['webhook_invalid'] = '1';
			}

			$updated['block_disposable_emails'] = $post_bool( 'block_disposable_emails' );
			$updated['enable_honeypot']         = $post_bool( 'enable_honeypot' );
			$updated['custom_blocked_domains']  = $post_textarea( 'custom_blocked_domains' );
			$updated['alert_email']             = sanitize_email( $post_str( 'alert_email', '' ) );
			$updated['webhook_url']             = $webhook_url;
			$updated['turnstile_secret_key']    = trim( $post_str( 'turnstile_secret_key', '' ) );
			$updated['log_retention_days']      = max( 7, min( 365, absint( $post_str( 'log_retention_days', '30' ) ) ) );
		}

		update_option( KCTS_Settings::OPTION_KEY, $updated );

		wp_safe_redirect( add_query_arg( $redirect_args, admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Reset Emergency Shield manually.
	 */
	public static function handle_reset_emergency() {
		if ( ! current_user_can( 'manage_woocommerce' ) ) {
			wp_die( esc_html__( 'Unauthorized.', 'kintlora-card-testing-shield' ) );
		}
		check_admin_referer( 'kcts_reset_emergency_nonce' );
		KCTS_Velocity::reset_emergency();

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'            => 'kintlora-card-testing-shield',
					'emergency_reset' => '1',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Export recent security events as CSV.
	 */
	public static function handle_csv_export() {
		if ( ! current_user_can( 'manage_woocommerce' ) ) {
			wp_die( esc_html__( 'Unauthorized.', 'kintlora-card-testing-shield' ) );
		}
		check_admin_referer( 'kcts_export_csv_nonce' );

		$rows = KCTS_Logger::get_recent( 500 );
		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="kintlora-card-testing-shield-log-' . gmdate( 'Ymd-His' ) . '.csv"' );

		$lines   = array();
		$lines[] = implode(
			',',
			array_map(
				array( 'KCTS_Logger', 'csv_cell' ),
				array( 'ID', 'Timestamp (UTC)', 'Event', 'Reason', 'Channel', 'IP Hash', 'Email Domain', 'Order ID', 'Route', 'Details JSON' )
			)
		);
		foreach ( $rows as $row ) {
			$lines[] = implode(
				',',
				array_map(
					array( 'KCTS_Logger', 'csv_cell' ),
					array(
						$row['id'],
						$row['created_at'],
						$row['event_type'],
						$row['reason_code'],
						$row['channel'],
						$row['ip_hash'],
						$row['email_domain'],
						$row['order_id'],
						$row['route'],
						$row['details_json'],
					)
				)
			);
		}
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Plain text CSV download response.
		echo implode( "\r\n", $lines ) . "\r\n";
		exit;
	}

	/**
	 * Render admin page.
	 */
	public static function render_page() {
		if ( ! current_user_can( 'manage_woocommerce' ) ) {
			return;
		}
		$settings   = KCTS_Settings::all();
		$stats      = KCTS_Logger::get_stats( 30 );
		$checks     = KCTS_Settings::get_readiness_checks();
		$events     = KCTS_Logger::get_recent( 50 );
		$emergency  = KCTS_Velocity::is_emergency_active();
		$rem_min    = $emergency ? (int) ceil( KCTS_Velocity::get_emergency_remaining_seconds() / 60 ) : 0;
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only navigation tab.
		$active_tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'shield';
		if ( ! in_array( $active_tab, array( 'shield', 'rules', 'logs' ), true ) ) {
			$active_tab = 'shield';
		}
		$base_url = admin_url( 'admin.php?page=kintlora-card-testing-shield' );
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'Kintlora Card Testing Shield', 'kintlora-card-testing-shield' ); ?> <span style="font-size:13px;font-weight:400;color:#64748b;">v<?php echo esc_html( KCTS_VERSION ); ?> · <?php esc_html_e( 'Local-First · Zero CAPTCHA by default', 'kintlora-card-testing-shield' ); ?></span></h1>

			<?php // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status notice. ?>
			<?php if ( isset( $_GET['updated'] ) ) : ?>
				<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Card Testing Shield settings saved.', 'kintlora-card-testing-shield' ); ?></p></div>
			<?php endif; ?>
			<?php // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status notice. ?>
			<?php if ( isset( $_GET['webhook_invalid'] ) ) : ?>
				<div class="notice notice-warning is-dismissible"><p><?php esc_html_e( 'Webhook URL was not saved because it must be a valid public HTTPS URL.', 'kintlora-card-testing-shield' ); ?></p></div>
			<?php endif; ?>
			<?php // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status notice. ?>
			<?php if ( isset( $_GET['emergency_reset'] ) ) : ?>
				<div class="notice notice-info is-dismissible"><p><?php esc_html_e( 'Emergency Shield has been reset.', 'kintlora-card-testing-shield' ); ?></p></div>
			<?php endif; ?>

			<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:16px 0;max-width:980px;">
				<div class="card" style="margin:0;padding:14px;"><strong><?php esc_html_e( 'Blocked (30d)', 'kintlora-card-testing-shield' ); ?></strong><div style="font-size:26px;font-weight:600;margin-top:4px;color:#0f172a;"><?php echo esc_html( (string) $stats['blocked'] ); ?></div></div>
				<div class="card" style="margin:0;padding:14px;"><strong><?php esc_html_e( 'Monitored (30d)', 'kintlora-card-testing-shield' ); ?></strong><div style="font-size:26px;font-weight:600;margin-top:4px;color:#475569;"><?php echo esc_html( (string) $stats['monitored'] ); ?></div></div>
				<div class="card" style="margin:0;padding:14px;"><strong><?php esc_html_e( 'Failed Payments (30d)', 'kintlora-card-testing-shield' ); ?></strong><div style="font-size:26px;font-weight:600;margin-top:4px;color:#b45309;"><?php echo esc_html( (string) $stats['payment_failed'] ); ?></div></div>
				<div class="card" style="margin:0;padding:14px;">
					<strong><?php esc_html_e( 'Emergency Shield', 'kintlora-card-testing-shield' ); ?></strong>
					<?php if ( $emergency ) : ?>
						<div style="font-size:15px;font-weight:600;margin-top:6px;color:#b91c1c;">
							<?php
							/* translators: %d: Minutes remaining. */
							echo esc_html( sprintf( __( 'ACTIVE (%d min left)', 'kintlora-card-testing-shield' ), $rem_min ) );
							?>
						</div>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top:8px;">
							<input type="hidden" name="action" value="kcts_reset_emergency">
							<?php wp_nonce_field( 'kcts_reset_emergency_nonce' ); ?>
							<button type="submit" class="button button-small"><?php esc_html_e( 'Reset Shield', 'kintlora-card-testing-shield' ); ?></button>
						</form>
					<?php else : ?>
						<div style="font-size:15px;font-weight:600;margin-top:6px;color:#15803d;"><?php esc_html_e( 'Standing By (Normal)', 'kintlora-card-testing-shield' ); ?></div>
					<?php endif; ?>
				</div>
			</div>

			<div class="card" style="max-width:980px;padding:14px 18px;margin-bottom:18px;">
				<h2 style="margin:0 0 10px;font-size:15px;"><?php esc_html_e( 'Checkout Security Readiness Check', 'kintlora-card-testing-shield' ); ?></h2>
				<table class="widefat striped" style="border:0;">
					<tbody>
						<?php foreach ( $checks as $c ) : ?>
							<?php
							$badge_color = 'ok' === $c['status'] ? '#15803d' : ( 'warn' === $c['status'] ? '#b45309' : '#475569' );
							$badge_bg    = 'ok' === $c['status'] ? '#dcfce7' : ( 'warn' === $c['status'] ? '#fef3c7' : '#f1f5f9' );
							$badge_text  = 'ok' === $c['status'] ? 'OK' : ( 'warn' === $c['status'] ? 'CHECK' : 'INFO' );
							?>
							<tr>
								<td style="width:280px;"><strong><?php echo esc_html( $c['label'] ); ?></strong></td>
								<td style="width:74px;"><span style="display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600;background:<?php echo esc_attr( $badge_bg ); ?>;color:<?php echo esc_attr( $badge_color ); ?>;"><?php echo esc_html( $badge_text ); ?></span></td>
								<td><?php echo esc_html( $c['value'] ); ?></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			</div>

			<nav class="nav-tab-wrapper" style="max-width:980px;margin-bottom:16px;">
				<a href="<?php echo esc_url( add_query_arg( 'tab', 'shield', $base_url ) ); ?>" class="nav-tab<?php echo 'shield' === $active_tab ? ' nav-tab-active' : ''; ?>"><?php esc_html_e( 'Shield & Circuit Breaker', 'kintlora-card-testing-shield' ); ?></a>
				<a href="<?php echo esc_url( add_query_arg( 'tab', 'rules', $base_url ) ); ?>" class="nav-tab<?php echo 'rules' === $active_tab ? ' nav-tab-active' : ''; ?>"><?php esc_html_e( 'Rules & Alerts', 'kintlora-card-testing-shield' ); ?></a>
				<a href="<?php echo esc_url( add_query_arg( 'tab', 'logs', $base_url ) ); ?>" class="nav-tab<?php echo 'logs' === $active_tab ? ' nav-tab-active' : ''; ?>">
					<?php
					/* translators: %d: Event count. */
					echo esc_html( sprintf( __( 'Attack Log (%d)', 'kintlora-card-testing-shield' ), count( $events ) ) );
					?>
				</a>
			</nav>

			<?php if ( 'shield' === $active_tab ) : ?>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="max-width:980px;">
					<input type="hidden" name="action" value="kcts_save_settings">
					<input type="hidden" name="active_tab" value="shield">
					<?php wp_nonce_field( 'kcts_save_settings_nonce' ); ?>
					<table class="form-table">
						<tr>
							<th scope="row"><?php esc_html_e( 'Operating Mode', 'kintlora-card-testing-shield' ); ?></th>
							<td>
								<label style="display:block;margin-bottom:6px;">
									<input type="radio" name="mode" value="active" <?php checked( $settings['mode'], 'active' ); ?>>
									<strong><?php esc_html_e( 'Active Shield (Recommended)', 'kintlora-card-testing-shield' ); ?></strong> — <?php esc_html_e( 'Block bot checkouts before orders or payment gateway calls are created.', 'kintlora-card-testing-shield' ); ?>
								</label>
								<label style="display:block;">
									<input type="radio" name="mode" value="monitor" <?php checked( $settings['mode'], 'monitor' ); ?>>
									<strong><?php esc_html_e( 'Monitor Only (Dry-Run)', 'kintlora-card-testing-shield' ); ?></strong> — <?php esc_html_e( 'Log what would be blocked without rejecting any checkout requests. Ideal for first-day verification on live stores.', 'kintlora-card-testing-shield' ); ?>
								</label>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Protected Surfaces', 'kintlora-card-testing-shield' ); ?></th>
							<td>
								<label style="display:block;margin-bottom:6px;"><input type="checkbox" name="enable_store_api_guard" value="1" <?php checked( (int) $settings['enable_store_api_guard'], 1 ); ?>> <?php esc_html_e( 'Guard WooCommerce Store API checkout & batch routes (/wc/store/v1/checkout, /wc/store/checkout, /batch)', 'kintlora-card-testing-shield' ); ?></label>
								<label style="display:block;margin-bottom:6px;"><input type="checkbox" name="enable_classic_guard" value="1" <?php checked( (int) $settings['enable_classic_guard'], 1 ); ?>> <?php esc_html_e( 'Guard Classic WooCommerce Checkout (?wc-ajax=checkout)', 'kintlora-card-testing-shield' ); ?></label>
								<label style="display:block;margin-bottom:6px;"><input type="checkbox" name="exempt_logged_in" value="1" <?php checked( (int) $settings['exempt_logged_in'], 1 ); ?>> <?php esc_html_e( 'Exempt logged-in customers from browser proof cookie check (velocity limits still apply)', 'kintlora-card-testing-shield' ); ?></label>
								<label style="display:block;"><input type="checkbox" name="trust_cf_ip_header" value="1" <?php checked( (int) $settings['trust_cf_ip_header'], 1 ); ?>> <?php esc_html_e( 'Trust Cloudflare CF-Connecting-IP header (enable ONLY if your origin is strictly behind Cloudflare)', 'kintlora-card-testing-shield' ); ?></label>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Minimum Dwell Time (seconds)', 'kintlora-card-testing-shield' ); ?></th>
							<td>
								<input type="number" min="0" max="30" name="min_dwell_seconds" value="<?php echo esc_attr( (string) $settings['min_dwell_seconds'] ); ?>" class="small-text">
								<p class="description"><?php esc_html_e( 'Blocks chained scripts that fetch a proof token and immediately submit checkout in under N seconds. Default: 3 seconds.', 'kintlora-card-testing-shield' ); ?></p>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Per-IP Failure Velocity', 'kintlora-card-testing-shield' ); ?></th>
							<td>
								<input type="number" min="2" max="50" name="ip_fail_limit" value="<?php echo esc_attr( (string) $settings['ip_fail_limit'] ); ?>" class="small-text">
								<?php esc_html_e( 'failed payments within', 'kintlora-card-testing-shield' ); ?>
								<input type="number" min="1" max="120" name="ip_fail_window_min" value="<?php echo esc_attr( (string) $settings['ip_fail_window_min'] ); ?>" class="small-text">
								<?php esc_html_e( 'min → block IP for', 'kintlora-card-testing-shield' ); ?>
								<input type="number" min="1" max="1440" name="ip_block_duration_min" value="<?php echo esc_attr( (string) $settings['ip_block_duration_min'] ); ?>" class="small-text">
								<?php esc_html_e( 'min', 'kintlora-card-testing-shield' ); ?>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Global Emergency Circuit Breaker', 'kintlora-card-testing-shield' ); ?></th>
							<td>
								<input type="number" min="3" max="200" name="global_fail_limit" value="<?php echo esc_attr( (string) $settings['global_fail_limit'] ); ?>" class="small-text">
								<?php esc_html_e( 'failed payments store-wide within', 'kintlora-card-testing-shield' ); ?>
								<input type="number" min="1" max="60" name="global_fail_window_min" value="<?php echo esc_attr( (string) $settings['global_fail_window_min'] ); ?>" class="small-text">
								<?php esc_html_e( 'min → activate Emergency Shield for', 'kintlora-card-testing-shield' ); ?>
								<input type="number" min="5" max="720" name="emergency_duration_min" value="<?php echo esc_attr( (string) $settings['emergency_duration_min'] ); ?>" class="small-text">
								<?php esc_html_e( 'min', 'kintlora-card-testing-shield' ); ?>
								<p class="description"><?php esc_html_e( 'Stops rotating residential-IP card-testing swarms that bypass single-IP rate limits and risk Stripe/PayPal freezes.', 'kintlora-card-testing-shield' ); ?></p>
								<select name="emergency_action" style="margin-top:8px;">
									<option value="strict_proof_or_turnstile" <?php selected( $settings['emergency_action'], 'strict_proof_or_turnstile' ); ?>><?php esc_html_e( 'Enforce strict proof (+ optional Turnstile if configured)', 'kintlora-card-testing-shield' ); ?></option>
									<option value="pause_guest_checkout" <?php selected( $settings['emergency_action'], 'pause_guest_checkout' ); ?>><?php esc_html_e( 'Temporarily pause guest checkout until reset/expired', 'kintlora-card-testing-shield' ); ?></option>
								</select>
							</td>
						</tr>
					</table>
					<?php submit_button( __( 'Save Shield Settings', 'kintlora-card-testing-shield' ) ); ?>
				</form>
			<?php elseif ( 'rules' === $active_tab ) : ?>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="max-width:980px;">
					<input type="hidden" name="action" value="kcts_save_settings">
					<input type="hidden" name="active_tab" value="rules">
					<?php wp_nonce_field( 'kcts_save_settings_nonce' ); ?>
					<table class="form-table">
						<tr>
							<th scope="row"><?php esc_html_e( 'Hygiene Rules', 'kintlora-card-testing-shield' ); ?></th>
							<td>
								<label style="display:block;margin-bottom:6px;"><input type="checkbox" name="block_disposable_emails" value="1" <?php checked( (int) $settings['block_disposable_emails'], 1 ); ?>> <?php esc_html_e( 'Block known disposable / throwaway email domains at checkout', 'kintlora-card-testing-shield' ); ?></label>
								<label style="display:block;"><input type="checkbox" name="enable_honeypot" value="1" <?php checked( (int) $settings['enable_honeypot'], 1 ); ?>> <?php esc_html_e( 'Enable hidden honeypot field on classic checkout', 'kintlora-card-testing-shield' ); ?></label>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Custom Blocked Email Domains', 'kintlora-card-testing-shield' ); ?></th>
							<td>
								<textarea name="custom_blocked_domains" rows="4" class="large-text" placeholder="example-burner.com&#10;spam-domain.net"><?php echo esc_textarea( (string) $settings['custom_blocked_domains'] ); ?></textarea>
								<p class="description"><?php esc_html_e( 'One domain per line (also blocks subdomains). Mainstream providers are never blocked by default.', 'kintlora-card-testing-shield' ); ?></p>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Alert Email', 'kintlora-card-testing-shield' ); ?></th>
							<td><input type="email" name="alert_email" value="<?php echo esc_attr( (string) $settings['alert_email'] ); ?>" class="regular-text"></td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Optional Slack / Discord Webhook URL', 'kintlora-card-testing-shield' ); ?></th>
							<td>
								<input type="url" name="webhook_url" value="<?php echo esc_attr( (string) $settings['webhook_url'] ); ?>" class="regular-text" placeholder="https://hooks.slack.com/services/...">
								<p class="description"><?php esc_html_e( 'Off unless entered. Receives Emergency Shield spike notifications over HTTPS only.', 'kintlora-card-testing-shield' ); ?></p>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Optional Cloudflare Turnstile Secret Key', 'kintlora-card-testing-shield' ); ?></th>
							<td>
								<input type="password" name="turnstile_secret_key" value="<?php echo esc_attr( (string) $settings['turnstile_secret_key'] ); ?>" class="regular-text" placeholder="<?php esc_attr_e( 'Secret Key (optional)', 'kintlora-card-testing-shield' ); ?>" autocomplete="new-password">
								<p class="description"><?php esc_html_e( 'Only checked during Emergency Shield escalation if your storefront supplies a Turnstile token (x-cf-turnstile-response header or payload). Leave blank for zero-CAPTCHA protection.', 'kintlora-card-testing-shield' ); ?></p>
							</td>
						</tr>
						<tr>
							<th scope="row"><?php esc_html_e( 'Log Retention (Days)', 'kintlora-card-testing-shield' ); ?></th>
							<td><input type="number" min="7" max="365" name="log_retention_days" value="<?php echo esc_attr( (string) $settings['log_retention_days'] ); ?>" class="small-text"></td>
						</tr>
					</table>
					<?php submit_button( __( 'Save Rules & Alerts', 'kintlora-card-testing-shield' ) ); ?>
				</form>
			<?php else : ?>
				<div style="max-width:980px;">
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-bottom:12px;">
						<input type="hidden" name="action" value="kcts_export_csv">
						<?php wp_nonce_field( 'kcts_export_csv_nonce' ); ?>
						<button type="submit" class="button button-secondary"><?php esc_html_e( 'Export Attack Log CSV (Free)', 'kintlora-card-testing-shield' ); ?></button>
					</form>
					<table class="widefat striped">
						<thead>
							<tr>
								<th><?php esc_html_e( 'Time (UTC)', 'kintlora-card-testing-shield' ); ?></th>
								<th><?php esc_html_e( 'Event', 'kintlora-card-testing-shield' ); ?></th>
								<th><?php esc_html_e( 'Reason', 'kintlora-card-testing-shield' ); ?></th>
								<th><?php esc_html_e( 'Channel', 'kintlora-card-testing-shield' ); ?></th>
								<th><?php esc_html_e( 'IP Hash', 'kintlora-card-testing-shield' ); ?></th>
								<th><?php esc_html_e( 'Domain', 'kintlora-card-testing-shield' ); ?></th>
								<th><?php esc_html_e( 'Details', 'kintlora-card-testing-shield' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php if ( empty( $events ) ) : ?>
								<tr><td colspan="7"><?php esc_html_e( 'No security events recorded yet.', 'kintlora-card-testing-shield' ); ?></td></tr>
							<?php else : ?>
								<?php foreach ( $events as $ev ) : ?>
									<tr>
										<td><?php echo esc_html( (string) $ev['created_at'] ); ?></td>
										<td><code><?php echo esc_html( (string) $ev['event_type'] ); ?></code></td>
										<td><code><?php echo esc_html( (string) $ev['reason_code'] ); ?></code></td>
										<td><?php echo esc_html( (string) $ev['channel'] ); ?></td>
										<td><code><?php echo esc_html( (string) $ev['ip_hash'] ); ?></code></td>
										<td><?php echo esc_html( (string) ( $ev['email_domain'] ?: '—' ) ); ?></td>
										<td><code style="font-size:11px;word-break:break-all;"><?php echo esc_html( (string) $ev['details_json'] ); ?></code></td>
									</tr>
								<?php endforeach; ?>
							<?php endif; ?>
						</tbody>
					</table>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}
}
