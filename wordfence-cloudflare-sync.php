<?php
/**
 * Plugin Name: Wordfence to Cloudflare Sync
 * Description: Automatically pushes frequently blocked IPs from Wordfence to a Cloudflare WAF block rule, stopping attacks at the edge.
 * Version: 0.1.0
 * Author: Gerry Pedraza
 * License: GPL-2.0-or-later
 *
 * How it works:
 * 1. On a configurable WP-Cron schedule, queries Wordfence's blocked IP data
 * 2. IPs exceeding a block threshold are pushed to a Cloudflare WAF custom rule
 * 3. Attacks are then blocked at Cloudflare's edge, before reaching your server
 *
 * Requirements:
 * - Wordfence (free or premium) installed and active
 * - Cloudflare account with the zone proxied (free plan works)
 * - A Cloudflare API token with Zone > Firewall Services > Edit permission
 */

if (!defined('ABSPATH')) {
    exit;
}

class Wordfence_Cloudflare_Sync {

    const OPTION_KEY = 'wfcf_sync_settings';
    const CRON_HOOK = 'wfcf_sync_blocked_ips';
    const LOG_OPTION = 'wfcf_sync_log';

    private $settings;

    public function __construct() {
        $this->settings = get_option(self::OPTION_KEY, $this->defaults());

        // Admin menu
        add_action('admin_menu', [$this, 'add_admin_menu']);
        add_action('admin_init', [$this, 'register_settings']);

        // Cron
        add_action(self::CRON_HOOK, [$this, 'sync_blocked_ips']);
        add_filter('cron_schedules', [$this, 'add_cron_schedule']);

        // Activation/deactivation
        register_activation_hook(__FILE__, [$this, 'activate']);
        register_deactivation_hook(__FILE__, [$this, 'deactivate']);

        // Manual sync via admin action
        add_action('admin_post_wfcf_manual_sync', [$this, 'handle_manual_sync']);
    }

    private function defaults() {
        return [
            'cf_api_token'   => '',
            'cf_zone_id'     => '',
            'cf_rule_id'     => '',
            'cf_ruleset_id'  => '',
            'block_threshold' => 50,
            'lookback_hours'  => 24,
            'max_ips'         => 100,
            'sync_interval'   => 'hourly',
            'enabled'         => false,
        ];
    }

    // -------------------------------------------------------------------------
    // Core sync logic
    // -------------------------------------------------------------------------

    public function sync_blocked_ips() {
        if (empty($this->settings['enabled'])) {
            return;
        }

        $ips = $this->get_wordfence_blocked_ips();
        if (empty($ips)) {
            $this->log('No IPs exceeded threshold');
            return;
        }

        $current_ips = $this->get_cloudflare_rule_ips();
        $new_ips = array_diff($ips, $current_ips);

        if (empty($new_ips)) {
            $this->log('No new IPs to add (' . count($current_ips) . ' already blocked)');
            return;
        }

        $merged = array_unique(array_merge($current_ips, $new_ips));

        // Respect max IPs limit
        $max = intval($this->settings['max_ips']);
        if (count($merged) > $max) {
            $merged = array_slice($merged, -$max);
        }

        $result = $this->update_cloudflare_rule($merged);

        if ($result) {
            $this->log('Added ' . count($new_ips) . ' IPs: ' . implode(', ', $new_ips) . ' (total: ' . count($merged) . ')');
        } else {
            $this->log('Failed to update Cloudflare rule');
        }
    }

    private function get_wordfence_blocked_ips() {
        global $wpdb;

        // Wordfence stores blocked hits in the wfHits table
        $table = $wpdb->prefix . 'wfHits';
        if ($wpdb->get_var("SHOW TABLES LIKE '$table'") !== $table) {
            $this->log('Wordfence hits table not found');
            return [];
        }

        $lookback = intval($this->settings['lookback_hours']);
        $threshold = intval($this->settings['block_threshold']);
        $since = time() - ($lookback * 3600);

        // Query IPs that were blocked more than threshold times
        $results = $wpdb->get_results($wpdb->prepare(
            "SELECT IP, COUNT(*) as block_count
             FROM $table
             WHERE ctime > %d
               AND action = 'blocked:waf'
             GROUP BY IP
             HAVING block_count >= %d
             ORDER BY block_count DESC",
            $since,
            $threshold
        ));

        $ips = [];
        foreach ($results as $row) {
            $ip = long2ip($row->IP);
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                $ips[] = $ip;
            }
        }

        return $ips;
    }

    // -------------------------------------------------------------------------
    // Cloudflare API
    // -------------------------------------------------------------------------

    private function get_cloudflare_rule_ips() {
        $response = $this->cf_api('GET', sprintf(
            'zones/%s/rulesets/%s',
            $this->settings['cf_zone_id'],
            $this->settings['cf_ruleset_id']
        ));

        if (!$response || empty($response['result']['rules'])) {
            return [];
        }

        $rule_id = $this->settings['cf_rule_id'];
        foreach ($response['result']['rules'] as $rule) {
            if ($rule['id'] === $rule_id) {
                preg_match_all('/\d+\.\d+\.\d+\.\d+(?:\/\d+)?/', $rule['expression'], $matches);
                return $matches[0] ?? [];
            }
        }

        return [];
    }

    private function update_cloudflare_rule($ips) {
        $conditions = array_map(function ($ip) {
            if (strpos($ip, '/') !== false) {
                return '(ip.src in {' . $ip . '})';
            }
            return '(ip.src eq ' . $ip . ')';
        }, $ips);

        $expression = implode(' or ', $conditions);

        $response = $this->cf_api('PATCH', sprintf(
            'zones/%s/rulesets/%s/rules/%s',
            $this->settings['cf_zone_id'],
            $this->settings['cf_ruleset_id'],
            $this->settings['cf_rule_id']
        ), [
            'action'      => 'block',
            'description' => 'Block Attackers',
            'enabled'     => true,
            'expression'  => $expression,
        ]);

        return $response && !empty($response['success']);
    }

    private function cf_api($method, $endpoint, $body = null) {
        $args = [
            'method'  => $method,
            'headers' => [
                'Authorization' => 'Bearer ' . $this->settings['cf_api_token'],
                'Content-Type'  => 'application/json',
            ],
            'timeout' => 30,
        ];

        if ($body) {
            $args['body'] = wp_json_encode($body);
        }

        $response = wp_remote_request(
            'https://api.cloudflare.com/client/v4/' . $endpoint,
            $args
        );

        if (is_wp_error($response)) {
            $this->log('CF API error: ' . $response->get_error_message());
            return null;
        }

        return json_decode(wp_remote_retrieve_body($response), true);
    }

    // -------------------------------------------------------------------------
    // Admin UI
    // -------------------------------------------------------------------------

    public function add_admin_menu() {
        add_management_page(
            'Wordfence Cloudflare Sync',
            'WF-CF Sync',
            'manage_options',
            'wfcf-sync',
            [$this, 'render_admin_page']
        );
    }

    public function register_settings() {
        register_setting('wfcf_sync', self::OPTION_KEY, [
            'sanitize_callback' => [$this, 'sanitize_settings'],
        ]);
    }

    public function sanitize_settings($input) {
        $clean = $this->defaults();
        $clean['cf_api_token']    = sanitize_text_field($input['cf_api_token'] ?? '');
        $clean['cf_zone_id']      = sanitize_text_field($input['cf_zone_id'] ?? '');
        $clean['cf_rule_id']      = sanitize_text_field($input['cf_rule_id'] ?? '');
        $clean['cf_ruleset_id']   = sanitize_text_field($input['cf_ruleset_id'] ?? '');
        $clean['block_threshold'] = max(1, intval($input['block_threshold'] ?? 50));
        $clean['lookback_hours']  = max(1, intval($input['lookback_hours'] ?? 24));
        $clean['max_ips']         = max(10, intval($input['max_ips'] ?? 100));
        $clean['sync_interval']   = in_array($input['sync_interval'] ?? '', ['every_5_minutes', 'every_15_minutes', 'hourly', 'twicedaily'])
            ? $input['sync_interval'] : 'hourly';
        $clean['enabled']         = !empty($input['enabled']);

        // Reschedule cron if interval changed
        $old = get_option(self::OPTION_KEY, $this->defaults());
        if ($old['sync_interval'] !== $clean['sync_interval'] || $old['enabled'] !== $clean['enabled']) {
            wp_clear_scheduled_hook(self::CRON_HOOK);
            if ($clean['enabled']) {
                wp_schedule_event(time(), $clean['sync_interval'], self::CRON_HOOK);
            }
        }

        return $clean;
    }

    public function render_admin_page() {
        $s = get_option(self::OPTION_KEY, $this->defaults());
        $log = get_option(self::LOG_OPTION, []);
        $next = wp_next_scheduled(self::CRON_HOOK);
        ?>
        <div class="wrap">
            <h1>Wordfence &rarr; Cloudflare Sync</h1>
            <p>Automatically push frequently blocked IPs from Wordfence to a Cloudflare WAF rule, blocking attacks at the edge.</p>

            <form method="post" action="options.php">
                <?php settings_fields('wfcf_sync'); ?>
                <table class="form-table">
                    <tr>
                        <th>Enable Sync</th>
                        <td><label><input type="checkbox" name="<?php echo self::OPTION_KEY; ?>[enabled]" value="1" <?php checked($s['enabled']); ?>> Automatically sync blocked IPs to Cloudflare</label></td>
                    </tr>
                    <tr>
                        <th>Cloudflare API Token</th>
                        <td><input type="password" name="<?php echo self::OPTION_KEY; ?>[cf_api_token]" value="<?php echo esc_attr($s['cf_api_token']); ?>" class="regular-text">
                        <p class="description">Needs Zone &gt; Firewall Services &gt; Edit permission</p></td>
                    </tr>
                    <tr>
                        <th>Zone ID</th>
                        <td><input type="text" name="<?php echo self::OPTION_KEY; ?>[cf_zone_id]" value="<?php echo esc_attr($s['cf_zone_id']); ?>" class="regular-text"></td>
                    </tr>
                    <tr>
                        <th>Ruleset ID</th>
                        <td><input type="text" name="<?php echo self::OPTION_KEY; ?>[cf_ruleset_id]" value="<?php echo esc_attr($s['cf_ruleset_id']); ?>" class="regular-text">
                        <p class="description">The custom firewall ruleset ID containing your block rule</p></td>
                    </tr>
                    <tr>
                        <th>Rule ID</th>
                        <td><input type="text" name="<?php echo self::OPTION_KEY; ?>[cf_rule_id]" value="<?php echo esc_attr($s['cf_rule_id']); ?>" class="regular-text">
                        <p class="description">The specific "Block Attackers" rule ID within the ruleset</p></td>
                    </tr>
                    <tr>
                        <th>Block Threshold</th>
                        <td><input type="number" name="<?php echo self::OPTION_KEY; ?>[block_threshold]" value="<?php echo esc_attr($s['block_threshold']); ?>" min="1" class="small-text">
                        <p class="description">Minimum Wordfence blocks before pushing IP to Cloudflare</p></td>
                    </tr>
                    <tr>
                        <th>Lookback Period</th>
                        <td><input type="number" name="<?php echo self::OPTION_KEY; ?>[lookback_hours]" value="<?php echo esc_attr($s['lookback_hours']); ?>" min="1" class="small-text"> hours</td>
                    </tr>
                    <tr>
                        <th>Max IPs in Rule</th>
                        <td><input type="number" name="<?php echo self::OPTION_KEY; ?>[max_ips]" value="<?php echo esc_attr($s['max_ips']); ?>" min="10" class="small-text">
                        <p class="description">Cloudflare expression limit — oldest IPs are dropped when exceeded</p></td>
                    </tr>
                    <tr>
                        <th>Sync Interval</th>
                        <td>
                            <select name="<?php echo self::OPTION_KEY; ?>[sync_interval]">
                                <option value="every_5_minutes" <?php selected($s['sync_interval'], 'every_5_minutes'); ?>>Every 5 minutes</option>
                                <option value="every_15_minutes" <?php selected($s['sync_interval'], 'every_15_minutes'); ?>>Every 15 minutes</option>
                                <option value="hourly" <?php selected($s['sync_interval'], 'hourly'); ?>>Hourly</option>
                                <option value="twicedaily" <?php selected($s['sync_interval'], 'twicedaily'); ?>>Twice daily</option>
                            </select>
                        </td>
                    </tr>
                </table>
                <?php submit_button('Save Settings'); ?>
            </form>

            <hr>
            <h2>Manual Sync</h2>
            <p>Next scheduled sync: <?php echo $next ? date('Y-m-d H:i:s', $next) : 'Not scheduled'; ?></p>
            <form method="post" action="<?php echo admin_url('admin-post.php'); ?>">
                <input type="hidden" name="action" value="wfcf_manual_sync">
                <?php wp_nonce_field('wfcf_manual_sync'); ?>
                <?php submit_button('Sync Now', 'secondary'); ?>
            </form>

            <hr>
            <h2>Recent Log</h2>
            <table class="widefat striped">
                <thead><tr><th>Time</th><th>Message</th></tr></thead>
                <tbody>
                <?php foreach (array_reverse(array_slice($log, -20)) as $entry): ?>
                    <tr>
                        <td><?php echo esc_html($entry['time']); ?></td>
                        <td><?php echo esc_html($entry['message']); ?></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (empty($log)): ?>
                    <tr><td colspan="2">No log entries yet</td></tr>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
        <?php
    }

    public function handle_manual_sync() {
        check_admin_referer('wfcf_manual_sync');

        if (!current_user_can('manage_options')) {
            wp_die('Unauthorized');
        }

        $this->sync_blocked_ips();
        wp_redirect(admin_url('tools.php?page=wfcf-sync&synced=1'));
        exit;
    }

    // -------------------------------------------------------------------------
    // Cron
    // -------------------------------------------------------------------------

    public function add_cron_schedule($schedules) {
        $schedules['every_5_minutes'] = [
            'interval' => 300,
            'display'  => 'Every 5 minutes',
        ];
        $schedules['every_15_minutes'] = [
            'interval' => 900,
            'display'  => 'Every 15 minutes',
        ];
        return $schedules;
    }

    public function activate() {
        if ($this->settings['enabled']) {
            wp_schedule_event(time(), $this->settings['sync_interval'], self::CRON_HOOK);
        }
    }

    public function deactivate() {
        wp_clear_scheduled_hook(self::CRON_HOOK);
    }

    // -------------------------------------------------------------------------
    // Logging
    // -------------------------------------------------------------------------

    private function log($message) {
        $log = get_option(self::LOG_OPTION, []);
        $log[] = [
            'time'    => current_time('Y-m-d H:i:s'),
            'message' => $message,
        ];
        // Keep last 50 entries
        $log = array_slice($log, -50);
        update_option(self::LOG_OPTION, $log);
    }
}

new Wordfence_Cloudflare_Sync();
