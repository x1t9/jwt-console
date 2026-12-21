<?php
/** Unit tests for Jwt_Auth_Authority gating matrix (pure logic). */
use PHPUnit\Framework\TestCase;

class AuthorityGuardTest extends TestCase {
	private function settings( array $overrides = [] ): array {
		return array_merge( Jwt_Auth_Authority::defaults(), $overrides );
	}
	public function test_defaults(): void {
		$d = Jwt_Auth_Authority::defaults();
		$this->assertTrue( $d['sitewide_jwt_enabled'] );
		$this->assertTrue( $d['jwt_bypass_enabled'] );
		$this->assertSame( [ '/wp-json/easy-mcp-ai/' ], $d['jwt_bypass_paths'] );
		$this->assertTrue( $d['preserve_other_jwt_flows'] );
		$this->assertFalse( $d['jwt_debug_logging'] );
	}
	public function test_bypassed_mcp_route_skips_guard(): void {
		$this->assertTrue( Jwt_Auth_Authority::should_skip_guard( '/wp-json/easy-mcp-ai/v1/mcp', 'POST', $this->settings() ) );
		$this->assertTrue( Jwt_Auth_Authority::should_skip_guard( '/subdir/wp-json/easy-mcp-ai/v1/mcp/', 'POST', $this->settings() ) );
		$this->assertTrue( Jwt_Auth_Authority::should_skip_guard( '/?rest_route=/easy-mcp-ai/v1/mcp', 'POST', $this->settings() ) );
	}
	public function test_non_bypassed_route_is_governed(): void {
		$this->assertFalse( Jwt_Auth_Authority::should_skip_guard( '/wp-json/wp/v2/posts', 'POST', $this->settings() ) );
		// Prefix must not match a sibling namespace.
		$this->assertFalse( Jwt_Auth_Authority::should_skip_guard( '/wp-json/easy-mcp-ai-evil/v1/mcp', 'POST', $this->settings() ) );
	}
	public function test_bypass_disabled_and_sitewide_on_governs_mcp(): void {
		$this->assertFalse( Jwt_Auth_Authority::should_skip_guard( '/wp-json/easy-mcp-ai/v1/mcp', 'POST', $this->settings( [ 'jwt_bypass_enabled' => false ] ) ) );
	}
	public function test_sitewide_off_skips_everywhere(): void {
		$s = $this->settings( [ 'sitewide_jwt_enabled' => false, 'jwt_bypass_enabled' => false ] );
		$this->assertTrue( Jwt_Auth_Authority::should_skip_guard( '/wp-json/easy-mcp-ai/v1/mcp', 'POST', $s ) );
		$this->assertTrue( Jwt_Auth_Authority::should_skip_guard( '/wp-json/wp/v2/posts', 'POST', $s ) );
	}
	public function test_options_preflight_skips(): void {
		$s = $this->settings( [ 'jwt_bypass_enabled' => false ] );
		$this->assertTrue( Jwt_Auth_Authority::should_skip_guard( '/wp-json/wp/v2/posts', 'OPTIONS', $s ) );
	}
	public function test_sanitize_paths_normalizes_and_rejects_unsafe(): void {
		$this->assertSame(
			[ '/wp-json/easy-mcp-ai/', '/wp-json/custom/v1/' ],
			Jwt_Auth_Authority::sanitize_paths( [ 'easy-mcp-ai', '/custom/v1/', 'https://evil.example/x', '/wp-json/../secret', '/wp-json/*', '' ] )
		);
	}
	public function test_settings_sanitizer_accepts_authority_fields(): void {
		$r = Jwt_Auth_Admin::sanitize_settings( [
			'sitewide_jwt_enabled' => 'false',
			'jwt_bypass_paths' => "/wp-json/easy-mcp-ai/\n/other",
			'jwt_debug_logging' => 1,
		] );
		$this->assertFalse( $r['sitewide_jwt_enabled'] );
		$this->assertSame( [ '/wp-json/easy-mcp-ai/', '/wp-json/other/' ], $r['jwt_bypass_paths'] );
		$this->assertTrue( $r['jwt_debug_logging'] );
	}
}
