package io.ghaylan.springboot.security.config

import io.ghaylan.springboot.security.AuthDescriptor
import io.ghaylan.springboot.security.SecurityContainer
import io.ghaylan.springboot.security.extractor.ApiKeyAuthExtractor
import io.ghaylan.springboot.security.extractor.BasicAuthExtractor
import io.ghaylan.springboot.security.extractor.BearerAuthExtractor
import io.ghaylan.springboot.security.extractor.HmacAuthExtractor
import io.ghaylan.springboot.security.filter.AccessDeniedHandler
import io.ghaylan.springboot.security.filter.AuthenticationEntryPoint
import io.ghaylan.springboot.security.filter.AuthenticationFilter
import io.ghaylan.springboot.security.ratelimit.AccessControlManager
import org.springframework.boot.autoconfigure.AutoConfiguration
import org.springframework.context.ApplicationContext
import org.springframework.context.annotation.Bean
import org.springframework.data.redis.core.ReactiveStringRedisTemplate
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity
import org.springframework.security.config.web.server.SecurityWebFiltersOrder
import org.springframework.security.config.web.server.ServerHttpSecurity
import org.springframework.security.web.server.SecurityWebFilterChain
import org.springframework.security.web.server.context.NoOpServerSecurityContextRepository
import org.springframework.web.cors.CorsConfiguration

/**
 * Base Spring Security configuration for JWT-based reactive authentication and authorization.
 *
 * This auto-configuration establishes a comprehensive security foundation for Spring WebFlux applications
 * with stateless authentication, dynamic role-based access control, and multiple authentication schemes.
 *
 * ## Key Features
 * - **Stateless JWT Authentication**: No server-side sessions, CORS/CSRF disabled for API design
 * - **Dynamic Authorization**: Security schemas applied based on endpoint configurations
 * - **Multi-Scheme Support**: Bearer tokens, API keys, HMAC signatures, and Basic authentication
 * - **Rate Limiting Integration**: Optional request throttling and abuse prevention
 * - **Standardized Error Handling**: Consistent JSON error responses for security violations
 *
 * ## Architecture
 * The configuration assembles security components into a cohesive pipeline:
 * 1. **Authentication Extractors**: Handle different authentication schemes
 * 2. **Security Container**: Manages schemas and coordinates authentication flow
 * 3. **Custom Filter**: Processes requests through authentication pipeline
 * 4. **Error Handlers**: Provide consistent error responses for security failures
 *
 * ## Security Model
 * - **Stateless Design**: Each request carries authentication credentials
 * - **Schema-Based Authorization**: Permissions defined per endpoint
 * - **Flexible Authentication**: Multiple schemes supported simultaneously
 * - **Performance Optimized**: Early rate limiting and efficient schema lookups
 */
@AutoConfiguration
@EnableWebFluxSecurity
open class BaseSecurityConfig
{

    /**
     * Creates access denied handler for authorization failures.
     *
     * Handles requests where authenticated users lack sufficient permissions,
     * returning standardized JSON error responses with HTTP 403 status.
     */
    @Bean
    open fun accessDeniedHandler(): AccessDeniedHandler = AccessDeniedHandler()


    /**
     * Creates authentication entry point for unauthenticated requests.
     *
     * Handles requests lacking valid authentication credentials,
     * returning standardized JSON error responses with HTTP 401 status.
     */
    @Bean
    open fun authenticationEntryPoint(): AuthenticationEntryPoint = AuthenticationEntryPoint()


    /**
     * Creates the central security container managing authentication and authorization.
     *
     * The container coordinates authentication extractors, authorization descriptors, and rate limiting
     * to provide unified security processing. Requires at least one authentication extractor to function.
     *
     * ## Authentication Extractors
     * - **ApiKeyAuthExtractor**: API key-based authentication for service clients
     * - **BasicAuthExtractor**: HTTP Basic authentication for legacy compatibility
     * - **BearerAuthExtractor**: JWT/OAuth Bearer token authentication
     * - **HmacAuthExtractor**: HMAC signature-based authentication for high security
     *
     * ## Optional Components
     * - **RateLimitManager**: Request throttling and abuse prevention
     * - **Dynamic Assembly**: Only available extractors are included in container
     *
     * @param appContext Spring application context for bean discovery
     * @param authDescriptor Project-specific authentication mapping and validation logic
     * @param apiKeyAuthExtractor Optional API key authentication handler
     * @param basicAuthExtractor Optional Basic authentication handler
     * @param bearerAuthExtractor Optional Bearer token authentication handler
     * @param hmacAuthExtractor Optional HMAC signature authentication handler
     * @param accessControlManager Optional rate limiting and throttling manager
     * @return Configured SecurityContainer with available authentication methods
     * @throws IllegalArgumentException if no authentication extractors are available
     */
    @Bean
    open fun securityContainer(
        appContext: ApplicationContext,
        authDescriptor: AuthDescriptor<*,*,*,*>,
        apiKeyAuthExtractor : ApiKeyAuthExtractor?,
        basicAuthExtractor : BasicAuthExtractor?,
        bearerAuthExtractor : BearerAuthExtractor?,
        hmacAuthExtractor : HmacAuthExtractor?,
        accessControlManager: AccessControlManager
    ) : SecurityContainer<*,*,*>
    {
        val authExtractors = listOfNotNull(
            apiKeyAuthExtractor,
            basicAuthExtractor,
            bearerAuthExtractor,
            hmacAuthExtractor)

        require(authExtractors.isNotEmpty()) {
            "SecurityContainer requires at least one authentication extractor to operate correctly."
        }

        return SecurityContainer(
            appContext = appContext,
            authDescriptor = authDescriptor,
            authExtractors = authExtractors,
            accessControlManager = accessControlManager)
    }


    /**
     * Creates the distributed access control and rate limiting manager.
     *
     * This component provides **centralized security enforcement** for:
     *
     * ## 1. Distributed Rate Limiting
     * - Uses Redis-backed **sliding window** rate limiting.
     * - Enforces limits per:
     *   - **IP address**
     *   - **User ID**
     *   - **Global endpoint usage**
     * - Atomicity is guaranteed using Redis Lua scripts, ensuring correctness
     *   even under heavy concurrent load or multi-instance deployments.
     * - Protects endpoints from abuse, brute-force attacks, scraping,
     *   or high-frequency access patterns.
     *
     * ## 2. Session & Token Revocation
     * - Provides **instant revocation** of:
     *   - All sessions belonging to a specific user (e.g., account suspension)
     *   - A single authentication token (e.g., logout, password reset, token leak)
     * - Revocations propagate immediately across all application nodes.
     * - Revoked entries have a TTL (default 1 hour) to avoid Redis bloat.
     *
     * ## Use Cases
     * - Defending login endpoints from brute-force attacks.
     * - Enforcing fair usage limits for public APIs.
     * - Suspending compromised accounts instantly.
     * - Invalidating leaked or manually revoked JWT/API tokens.
     *
     * ## Architecture
     * - Backed by `ReactiveStringRedisTemplate`
     * - Non-blocking I/O
     * - Fully compatible with Spring WebFlux reactive pipelines
     *
     * @param redisTemplate Reactive Redis interface used to store rate limit counters
     *                      and revocation entries.
     *
     * @return Configured `AccessControlManager` providing rate limit and session
     *         revocation logic to the security layer.
     */
    @Bean
    open fun accessControlManager(redisTemplate: ReactiveStringRedisTemplate) = AccessControlManager(redisTemplate)


    /**
     * Creates the main authentication filter for request processing.
     *
     * This filter handles the complete authentication workflow including token validation,
     * security schema enforcement, rate limiting, and access control for all requests.
     *
     * @param securityContainer Security container with authentication configuration
     * @return Configured AuthenticationFilter for request processing
     */
    @Bean
    open fun authenticationFilter(
        securityContainer: SecurityContainer<*,*,*>
    ) : AuthenticationFilter = AuthenticationFilter(securityContainer)


    /**
     * Configures the Spring Security filter chain with a complete, stateless, and API-centric
     * security model built for mobile and browser clients.
     *
     * This configuration integrates dynamic endpoint-level authorization, custom authentication
     * processing, and consistent error handling while maintaining strict deny-by-default policies.
     *
     * ## Core Security Architecture
     * - **Stateless**: No HTTP sessions or server-side authentication state. All requests are validated
     *   independently using tokens or custom schemes.
     * - **API-First**: Disables CSRF, HTTP Basic, and Form Login to ensure clean REST semantics.
     * - **Custom Authentication**: A dedicated `AuthenticationFilter` handles multi-scheme authentication
     *   (e.g., Bearer tokens, API keys, signature schemes), populating the reactive security context.
     * - **Error Standardization**: Custom `AuthenticationEntryPoint` and `AccessDeniedHandler` ensure all
     *   failures return consistent JSON messages with unified structure.
     *
     * ## CORS Configuration
     * CORS is configured using project-level definitions coming from the `SecurityContainer`:
     * - **Allowed Origins**: Fully controlled by the project's `corsConfig()`.
     * - **Open-by-Design**: `allowCredentials = false` enables wildcard origins ("*") across browsers.
     * - **Cross-Client Compatibility**: Supports requests from mobile apps, web browsers, and third-party
     *   integrations without requiring credentials.
     *
     * ## Authorization Strategy
     * Authorization is driven by the endpoint schemas defined in `SecurityContainer`:
     * - **Schema-Based Mapping**: Each endpoint schema specifies required roles/permissions.
     * - **Role & Permission Merging**: Required authorities are built from both roles and permissions.
     * - **Method-Level Security**: Matching is performed on both HTTP method and URI pattern.
     * - **Deny-by-Default**: Any request not matched by a schema is automatically rejected.
     *
     * ## Filter Ordering
     * The custom `AuthenticationFilter` is inserted **before** the standard authentication phase:
     * - Ensures request identity is resolved before Spring's built-in filters execute.
     * - Enables flexible authentication models that are independent of framework defaults.
     *
     * ## Reactive Considerations
     * - Uses `NoOpServerSecurityContextRepository` to avoid persisting security context between requests.
     * - Designed to run fully non-blocking inside Spring WebFlux.
     * - Authentication and authorization decisions are made per-request, consistent with reactive pipelines.
     *
     * @param http The reactive `ServerHttpSecurity` builder used to construct the filter chain.
     * @param authFilter Custom authentication filter for validating incoming requests and populating the security context.
     * @param entryPoint Entry point invoked when unauthenticated requests try to access protected endpoints.
     * @param accessDeniedHandler Handler invoked when authenticated users lack sufficient permissions.
     * @param securityContainer Central container providing endpoint schemas and project-level auth configuration.
     *
     * @return Fully configured `SecurityWebFilterChain` implementing all enforced security policies.
     */
    @Bean
    open fun securityWebFilterChain(
        http: ServerHttpSecurity,
        authFilter: AuthenticationFilter,
        entryPoint: AuthenticationEntryPoint,
        accessDeniedHandler: AccessDeniedHandler,
        securityContainer: SecurityContainer<*,*,*>
    ) : SecurityWebFilterChain
    {
        return http
            // Configure stateless API security
            .csrf { it.disable() }
            .httpBasic { it.disable() }
            .formLogin { it.disable() }

            // Configure stateless session management
            .securityContextRepository(NoOpServerSecurityContextRepository.getInstance())

            .cors { cors ->
                cors.configurationSource {
                    val projectConfig = securityContainer.authDescriptor.corsConfig()
                    val config = CorsConfiguration()
                    config.allowedOrigins = projectConfig.allowedOrigins
                    config.allowedMethods = projectConfig.allowedMethods
                    config.allowedHeaders = projectConfig.allowedHeaders
                    config.allowCredentials = false
                    config
                }
            }

            // Apply dynamic authorization based on security schemas
            .authorizeExchange { exchanges ->
                securityContainer.schemas.forEach { schema ->
                    val requiredRoles = (schema.roles.map { it.name } + schema.permissions.map { it.name }).toTypedArray()
                    exchanges.pathMatchers(schema.method, schema.uri).hasAnyAuthority(*requiredRoles)
                }

                // Deny all unmatched requests by default
                exchanges.anyExchange().denyAll()
            }

            // Configure custom error handling
            .exceptionHandling { handling ->
                handling.authenticationEntryPoint(entryPoint)
                handling.accessDeniedHandler(accessDeniedHandler)
            }

            // Add custom reactive authentication filter
            .addFilterBefore(authFilter, SecurityWebFiltersOrder.AUTHENTICATION)

            .build()
    }
}