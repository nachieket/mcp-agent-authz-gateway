# Sources

Checked on 10 Dec 2026. Re-check before relying on any of them.

- [MCP: Security best practices](https://modelcontextprotocol.io/specification/latest/basic/security_best_practices): token passthrough is explicitly forbidden; confused deputy.
- [MCP: Authorization security considerations](https://modelcontextprotocol.io/specification/draft/basic/authorization/security-considerations): servers must validate tokens were issued for them (audience binding).
- [OWASP: MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet): least privilege, output validation, approval binding.
- RFC 9728, OAuth 2.0 Protected Resource Metadata: served by the MCP Python SDK at `/.well-known/oauth-protected-resource/mcp`.
- RFC 8693, OAuth 2.0 Token Exchange, and Microsoft identity platform On-Behalf-Of flow: the downstream exchange pattern. Verify Entra specifics in Microsoft Learn.
- ISO 13616 (IBAN) country lengths, and the Luhn check for card numbers: redaction validation.
- Published test values only: Visa test PAN 4111 1111 1111 1111; example IBANs GB82 WEST 1234 5698 7654 32, GB29 NWBK 6016 1331 9268 19, GB33 BUKB 2020 1555 5555 55, DE89 3704 0044 0532 0130 00.
