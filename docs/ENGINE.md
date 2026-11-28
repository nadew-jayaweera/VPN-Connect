# Engine Compatibility

- **Engine**: `sing-box`
- **Tested version**: `1.14.6` (`ENGINE_MIN_VERSION = "1.14.6"`, `ENGINE_MAX_TESTED = "1.14.6"`)
- **Schema notes**:
  - Uses `sing-box` 1.12+ typed DNS server entries (`"type": "udp"` / `"type": "local"`) and `route.default_domain_resolver`.
  - Uses `tun.address` array (`["172.19.0.1/30", "fdfe:dcba:9876::1/126"]`) with `auto_route: true`.
  - Verified with `sing-box check -c <config>` across all golden configurations.
