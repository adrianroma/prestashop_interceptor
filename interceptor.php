<?php
/**
 * Interceptor Module
 * Blocks requests from specific countries using Cloudflare headers.
 */

if (!defined('_PS_VERSION_')) {
    exit;
}

class Interceptor extends Module
{
    /** @var string[] */
    private $blockedCountries = [
        'AF', 'AM', 'AZ', 'BH', 'BD', 'BT', 'BN', 'KH', 'CN', 'CY',
        'GE', 'IN', 'ID', 'IR', 'IQ', 'IL', 'JP', 'JO', 'KZ', 'KW',
        'KG', 'LA', 'LB', 'MY', 'MV', 'MN', 'MM', 'NP', 'KP', 'OM',
        'PK', 'PS', 'PH', 'QA', 'SA', 'SG', 'KR', 'LK', 'SY', 'TW',
        'TJ', 'TH', 'TL', 'TM', 'AE', 'UZ', 'VN', 'YE',
    ];

    public function __construct()
    {
        $this->name    = 'interceptor';
        $this->tab     = 'others';
        $this->version = '1.0.0';
        $this->author  = 'Custom';
        $this->need_instance = 0;
        $this->bootstrap = false;

        parent::__construct();

        $this->displayName = $this->l('Interceptor');
        $this->description = $this->l('Blocks visitors from restricted countries based on Cloudflare headers.');
        $this->ps_versions_compliancy = ['min' => '1.7.0.0', 'max' => _PS_VERSION_];
    }

    public function install()
    {
        return parent::install()
            && $this->registerHook('actionDispatcherBefore');
    }

    public function uninstall()
    {
        return $this->unregisterHook('actionDispatcherBefore')
            && parent::uninstall();
    }

    /**
     * Fires before the dispatcher processes any controller.
     * Reads Cloudflare country, Accept-Language, and client IP, then blocks if needed.
     */
    public function hookActionDispatcherBefore(array $_params = [])
    {
        $country  = strtoupper(trim($_SERVER['HTTP_CF_IPCOUNTRY'] ?? ''));
        $language = $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '';
        $ip       = $_SERVER['HTTP_CF_CONNECTING_IP']
                    ?? $_SERVER['HTTP_X_FORWARDED_FOR']
                    ?? $_SERVER['REMOTE_ADDR']
                    ?? '';

        if ($country === '' || !in_array($country, $this->blockedCountries, true)) {
            return;
        }

        PrestaShopLogger::addLog(
            sprintf(
                '[Interceptor] Blocked request — Country: %s | IP: %s | Language: %s | URI: %s',
                $country,
                $ip,
                $language,
                $_SERVER['REQUEST_URI'] ?? ''
            ),
            1,
            null,
            'Interceptor',
            0,
            true
        );

        header('HTTP/1.1 403 Forbidden');
        header('Content-Type: text/plain; charset=UTF-8');
        header('Cache-Control: no-store');
        echo 'Access denied.';
        exit;
    }
}
