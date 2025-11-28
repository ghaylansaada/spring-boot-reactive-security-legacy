package io.ghaylan.springboot.security.model

import org.springframework.http.HttpMethod

/**
 * Defines the Cross-Origin Resource Sharing (CORS) configuration used by the security layer.
 *
 * This configuration determines how browsers are permitted to interact with the API from
 * different domains. It is intentionally flexible to support both mobile and web clients,
 * and to allow external integrations when required.
 *
 * ## Defaults
 * The default values are designed for **public API scenarios**:
 * - **allowedOrigins = ["*"]**
 *   Allows any domain to access the API. Valid when `allowCredentials = false`.
 *
 * - **allowedMethods**
 *   Includes standard HTTP methods used in REST APIs (GET, POST, PUT, PATCH, DELETE, OPTIONS).
 *
 * - **allowedHeaders = ["*"]**
 *   Allows browsers to send any header, including custom application headers.
 *
 * These defaults ensure smooth interoperability for:
 * - Browser clients (frontend SPAs)
 * - Mobile applications
 * - External service integrations
 * - Third-party tools (e.g., Postman, curl)
 *
 * ## Credential Rules
 * This config is compatible with:
 * - `allowCredentials = false`: unrestricted wildcard origins are allowed.
 * - If a project requires cookies or credential-based authentication, origins must be explicitly listed
 *   and `"*"` must not be used. In that case, override this config with precise origins.
 *
 * ## Intended Usage
 * This class is consumed by the `securityWebFilterChain` configuration through
 * `securityContainer.authDescriptor.corsConfig()` and applied to WebFlux's CORS subsystem.
 *
 * Projects may override these values to:
 * - Restrict API usage to specific front-end domains
 * - Allow only certain HTTP methods
 * - Allow only a known set of headers
 * - Enforce stricter compliance with credentialed requests
 *
 * The class is immutable and safe for dependency injection.
 *
 * @property allowedOrigins List of allowed request origins (domains). `"*"` enables universal access.
 * @property allowedMethods List of allowed HTTP methods for cross-origin requests.
 * @property allowedHeaders List of allowed request headers for cross-origin requests.
 */
data class CorsConfig(
    val allowedOrigins: List<String> = listOf("*"),
    val allowedMethods: List<String> = listOf(
        HttpMethod.GET.name(),
        HttpMethod.POST.name(),
        HttpMethod.PUT.name(),
        HttpMethod.PATCH.name(),
        HttpMethod.DELETE.name(),
        HttpMethod.OPTIONS.name()),
    val allowedHeaders: List<String> = listOf("*"))
