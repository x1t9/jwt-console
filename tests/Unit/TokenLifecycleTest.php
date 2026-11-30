<?php

use JwtAuthenticator\Firebase\JWT\JWT;
use JwtAuthenticator\Firebase\JWT\Key;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../../includes/vendor/autoload.php';
require_once __DIR__ . '/../../includes/class-jwt-namespace-wrapper.php';
require_once __DIR__ . '/../../includes/class-jwt-auth-token-manager.php';

if ( ! defined( 'JWT_AUTH_SECRET_KEY' ) ) {
	define( 'JWT_AUTH_SECRET_KEY', 'token-lifecycle-test-secret-key-123456' );
}
if ( ! defined( 'ARRAY_A' ) ) {
	define( 'ARRAY_A', 'ARRAY_A' );
}
if ( ! class_exists( 'WP_User' ) ) {
	class WP_User {
		public int $ID;

		public function __construct( int $id ) {
			$this->ID = $id;
		}
	}
}
if ( ! class_exists( 'WP_Error' ) ) {
	class WP_Error {
		private string $code;

		public function __construct( string $code ) {
			$this->code = $code;
		}

		public function get_error_code(): string {
			return $this->code;
		}
	}
}
if ( ! function_exists( 'is_wp_error' ) ) {
	function is_wp_error( $value ): bool {
		return $value instanceof WP_Error;
	}
}
if ( ! function_exists( 'apply_filters' ) ) {
	function apply_filters( $hook, $value ) {
		return $value;
	}
}
if ( ! function_exists( 'get_option' ) ) {
	function get_option( $name, $default = false ) {
		return $default;
	}
}
if ( ! function_exists( 'get_bloginfo' ) ) {
	function get_bloginfo( $name ) {
		return 'https://example.test';
	}
}
if ( ! function_exists( 'wp_generate_uuid4' ) ) {
	function wp_generate_uuid4(): string {
		return 'lifecycle-' . uniqid( '', true );
	}
}
if ( ! function_exists( 'wp_unslash' ) ) {
	function wp_unslash( $value ) {
		return $value;
	}
}

final class TokenLifecycleTestDatabase {
	public string $prefix = 'wp_';
	public string $last_error = '';
	public array $inserted = [];
	public ?array $next_row = null;
	public int $query_result = 1;
	public array $queries = [];

	public function insert( string $table, array $data, array $format ): int {
		$this->inserted[] = $data;
		return 1;
	}

	public function prepare( string $query, ...$args ): string {
		return $query;
	}

	public function get_row( string $query, $output ): ?array {
		return $this->next_row;
	}

	public function query( string $query ): int {
		$this->queries[] = $query;
		return $this->query_result;
	}
}

final class TokenLifecycleTest extends TestCase {
	private TokenLifecycleTestDatabase $database;
	private Jwt_Auth_Token_Manager $manager;

	protected function setUp(): void {
		global $wpdb;
		$this->database = new TokenLifecycleTestDatabase();
		$wpdb           = $this->database;
		$this->manager  = Jwt_Auth_Token_Manager::get_instance();
	}

	public function test_one_time_token_has_signed_expiry_and_one_database_record(): void {
		$result = $this->manager->generate_token( new WP_User( 42 ), 'one_time', 120 );

		$this->assertIsArray( $result );
		$decoded = JWT::decode( $result['token'], new Key( JWT_AUTH_SECRET_KEY, 'HS256' ) );
		$this->assertSame( 'one_time', $decoded->token_mode );
		$this->assertObjectHasProperty( 'exp', $decoded );
		$this->assertCount( 1, $this->database->inserted );
		$this->assertSame( 'one_time', $this->database->inserted[0]['token_type'] );
	}

	public function test_renewable_token_uses_database_window_and_manual_renewal_keeps_same_jwt(): void {
		$result = $this->manager->generate_token( new WP_User( 42 ), 'renewable', 120, true );

		$this->assertIsArray( $result );
		$decoded = JWT::decode( $result['token'], new Key( JWT_AUTH_SECRET_KEY, 'HS256' ) );
		$this->assertSame( 'renewable', $decoded->token_mode );
		$this->assertObjectNotHasProperty( 'exp', $decoded );
		$this->assertSame( 120, $this->database->inserted[0]['renewal_window'] );

		$this->database->next_row = [ 'renewal_window' => 120 ];
		$renewed                  = $this->manager->renew_token( $result['token'] );

		$this->assertSame( $result['token'], $renewed['token'] );
		$this->assertSame( 120, $renewed['expires_in'] );
		$this->assertCount( 1, $this->database->queries );
	}

	public function test_expired_renewable_token_is_not_revived(): void {
		$result = $this->manager->generate_token( new WP_User( 42 ), 'renewable', 120 );
		$this->assertIsArray( $result );

		$this->database->next_row = null;
		$renewed                  = $this->manager->renew_token( $result['token'] );

		$this->assertInstanceOf( WP_Error::class, $renewed );
		$this->assertSame( 'jwt_auth_token_expired', $renewed->get_error_code() );
		$this->assertCount( 0, $this->database->queries );
	}

	public function test_auto_renewal_extends_the_database_lease_on_use(): void {
		$this->database->next_row = [
			'auto_refresh'   => 1,
			'renewal_window' => 120,
		];

		$this->assertTrue( $this->manager->validate_renewable_token( 'test-jti', 42 ) );
		$this->assertCount( 1, $this->database->queries );
		$this->assertStringContainsString( 'expires_at = %s', $this->database->queries[0] );
	}
}
