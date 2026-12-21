<?php
/**
 * JWT authority / route-bypass guard.
 *
 * Decides when JWT Console must NOT reject a request itself, so another
 * plugin's own authentication (for example Easy MCP AI's OAuth/API-key
 * handler on /wp-json/easy-mcp-ai/) can process it. Bypass only skips
 * JWT Console's rejection; it never grants access by itself and never
 * disables the downstream plugin's authentication.
 *
 * @package JWT_Authenticator
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Jwt_Auth_Authority {

	public const DEFAULT_BYPASS_PATHS = [ '/wp-json/easy-mcp-ai/' ];

	/** @return array<string,mixed> */
	public static function defaults(): array {
		return [
			'sitewide_jwt_enabled'     => true,
			'jwt_bypass_enabled'       => true,
			'jwt_bypass_paths'         => self::DEFAULT_BYPASS_PATHS,
			'preserve_other_jwt_flows' => true,
			'jwt_debug_logging'        => false,
		];
	}

	/** @return array<string,mixed> Effective settings (stored values over defaults). */
	public static function settings(): array {
		$defaults = self::defaults();
		if ( ! function_exists( 'get_option' ) ) {
			return $defaults;
		}
		$settings = $defaults;
		foreach ( [ 'sitewide_jwt_enabled', 'jwt_bypass_enabled', 'preserve_other_jwt_flows', 'jwt_debug_logging' ] as $key ) {
			$value = get_option( 'jwt_auth_' . $key, null );
			if ( null !== $value ) {
				$settings[ $key ] = self::to_bool( $value );
			}
		}
		$paths = get_option( 'jwt_auth_jwt_bypass_paths', null );
		if ( null !== $paths ) {
			if ( is_string( $paths ) ) {
				$decoded = json_decode( $paths, true );
				$paths   = is_array( $decoded ) ? $decoded : preg_split( '/\r\n|\r|\n/', $paths );
			}
			$settings['jwt_bypass_paths'] = self::sanitize_paths( is_array( $paths ) ? $paths : [] );
		}
		return $settings;
	}

	public static function to_bool( $value ): bool {
		if ( is_bool( $value ) ) {
			return $value;
		}
		if ( function_exists( 'rest_sanitize_boolean' ) ) {
			return rest_sanitize_boolean( $value );
		}
		return filter_var( $value, FILTER_VALIDATE_BOOLEAN );
	}

	/**
	 * Normalize a bypass prefix to /wp-json/<route>/ form.
	 * Accepts /wp-json/easy-mcp-ai, easy-mcp-ai/v1, /easy-mcp-ai/ etc.
	 */
	public static function normalize_path( string $path ): string {
		$path = trim( $path );
		if ( '' === $path ) {
			return '';
		}
		$path = (string) parse_url( $path, PHP_URL_PATH );
		$path = '/' . trim( $path, '/' ) . '/';
		if ( 0 !== strpos( $path, '/wp-json/' ) ) {
			$path = '/wp-json' . $path;
		}
		return preg_replace( '#/+#', '/', $path );
	}

	/** @param array<int,mixed> $paths @return string[] */
	public static function sanitize_paths( array $paths ): array {
		$clean = [];
		foreach ( $paths as $path ) {
			if ( ! is_scalar( $path ) ) {
				continue;
			}
			$path = function_exists( 'sanitize_text_field' ) ? sanitize_text_field( (string) $path ) : trim( (string) $path );
			// Reject schemes/hosts, wildcards and traversal: prefixes only.
			if ( '' === $path || false !== strpos( $path, '://' ) || false !== strpos( $path, '*' ) || false !== strpos( $path, '..' ) ) {
				continue;
			}
			$normalized = self::normalize_path( $path );
			if ( '/wp-json/' !== $normalized ) {
				$clean[] = $normalized;
			}
		}
		return array_values( array_unique( $clean ) );
	}

	/**
	 * Normalize a request URI or REST route to /wp-json/<route> form.
	 * Handles subdirectory installs, ?rest_route=/..., trailing slashes.
	 */
	public static function normalize_route( string $uri ): string {
		$uri = trim( $uri );
		if ( '' === $uri ) {
			return '';
		}
		$query = (string) parse_url( $uri, PHP_URL_QUERY );
		if ( '' !== $query ) {
			parse_str( $query, $params );
			if ( ! empty( $params['rest_route'] ) && is_string( $params['rest_route'] ) ) {
				$uri = $params['rest_route'];
			}
		}
		$path = (string) parse_url( $uri, PHP_URL_PATH );
		$pos  = strpos( $path, '/wp-json/' );
		if ( false !== $pos ) {
			$path = substr( $path, $pos );
		} elseif ( '/wp-json' === rtrim( $path, '/' ) ) {
			$path = '/wp-json/';
		} else {
			// Bare REST route such as /easy-mcp-ai/v1/mcp.
			$path = '/wp-json/' . trim( $path, '/' );
		}
		$path = preg_replace( '#/+#', '/', $path );
		return '/' . trim( $path, '/' );
	}

	public static function current_route(): string {
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) $_SERVER['REQUEST_URI'] : '';
		if ( function_exists( 'wp_unslash' ) ) {
			$uri = (string) wp_unslash( $uri );
		}
		return self::normalize_route( $uri );
	}

	public static function current_method(): string {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? (string) $_SERVER['REQUEST_METHOD'] : 'GET';
		if ( function_exists( 'wp_unslash' ) ) {
			$method = (string) wp_unslash( $method );
		}
		return strtoupper( trim( $method ) );
	}

	/** @param array<string,mixed>|null $settings */
	public static function is_bypassed_route( string $route, ?array $settings = null ): bool {
		$settings = $settings ?? self::settings();
		if ( empty( $settings['jwt_bypass_enabled'] ) ) {
			return false;
		}
		$route = self::normalize_route( $route ) . '/';
		foreach ( self::sanitize_paths( (array) ( $settings['jwt_bypass_paths'] ?? [] ) ) as $prefix ) {
			if ( 0 === strpos( $route, $prefix ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * True when JWT Console must not reject this request itself:
	 * CORS preflight, site-wide authority off, or a bypassed route.
	 * Downstream authentication still applies.
	 *
	 * @param array<string,mixed>|null $settings
	 */
	public static function should_skip_guard( string $route = '', string $method = '', ?array $settings = null ): bool {
		$settings = $settings ?? self::settings();
		$method   = '' !== $method ? strtoupper( $method ) : self::current_method();
		$route    = '' !== $route ? $route : self::current_route();
		$skip     = 'OPTIONS' === $method
			|| empty( $settings['sitewide_jwt_enabled'] )
			|| self::is_bypassed_route( $route, $settings );
		if ( $skip && ! empty( $settings['jwt_debug_logging'] ) ) {
			// Route + decision only. Never log tokens, headers or secrets.
			error_log( '[jwt-console] authority guard skipped for ' . $method . ' ' . self::normalize_route( $route ) );
		}
		return $skip;
	}

	/** Status for the admin dashboard indicator. */
	public static function mcp_endpoint_bypassed(): bool {
		return self::should_skip_guard( '/wp-json/easy-mcp-ai/v1/mcp', 'POST' );
	}

	/**
	 * rest_authentication_errors: clear only JWT Console's own
	 * jwt_auth_invalid_token rejection on skipped routes. Errors from
	 * other plugins are preserved when preserve_other_jwt_flows is on.
	 *
	 * @param mixed $error Existing error.
	 * @return mixed
	 */
	public static function filter_authentication_errors( $error ) {
		if ( ! is_object( $error ) || ! method_exists( $error, 'get_error_code' ) ) {
			return $error;
		}
		if ( ! self::should_skip_guard() ) {
			return $error;
		}
		if ( 'jwt_auth_invalid_token' === $error->get_error_code() ) {
			return null;
		}
		$settings = self::settings();
		return ! empty( $settings['preserve_other_jwt_flows'] ) ? $error : null;
	}
}
