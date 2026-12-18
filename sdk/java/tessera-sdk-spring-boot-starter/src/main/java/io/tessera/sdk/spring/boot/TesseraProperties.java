package io.tessera.sdk.spring.boot;

import java.net.URI;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Settings bound from {@code tessera.*} in {@code application.yml}.
 *
 * <pre>{@code
 * tessera:
 *   base-uri: https://api.tessera.example.com
 *   auth-token: ${TESSERA_TOKEN:}
 *   timeout: 30s
 *   max-retries: 3
 *   reactive:
 *     rsocket-uri: wss://api.tessera.example.com/v1/rsocket
 *     prefetch-count: 256
 *   resilience:
 *     circuit-breaker:
 *       failure-rate-threshold: 50
 *       sliding-window-size: 10
 *       wait-duration-in-open-state: 5s
 *     retry:
 *       max-attempts: 3
 *       wait-duration: 500ms
 *     rate-limiter:
 *       limit-for-period: 100
 *       limit-refresh-period: 1s
 *       timeout-duration: 2s
 *   metrics:
 *     enabled: true
 * }</pre>
 *
 * @param enabled whether any Tessera bean is auto-configured (default {@code true})
 * @param baseUri base URI of the Tessera REST API (default {@code http://localhost:8080})
 * @param authToken bearer token sent with every request, or {@code null} for none
 * @param timeout per-request timeout of the blocking {@code TesseraClient} (default 30s)
 * @param maxRetries retries of the blocking {@code TesseraClient} (default 3)
 * @param reactive settings of the reactive client
 * @param resilience Resilience4j settings applied to the reactive client
 * @param metrics Micrometer settings
 */
@ConfigurationProperties(prefix = "tessera")
public record TesseraProperties(
    @DefaultValue("true") boolean enabled,
    @DefaultValue("http://localhost:8080") URI baseUri,
    String authToken,
    @DefaultValue("30s") Duration timeout,
    @DefaultValue("3") int maxRetries,
    @DefaultValue Reactive reactive,
    @DefaultValue Resilience resilience,
    @DefaultValue Metrics metrics) {

    /**
     * Settings of {@code TesseraReactiveClient}.
     *
     * @param enabled whether the reactive client is auto-configured (default {@code true})
     * @param rsocketUri RSocket WebSocket endpoint; derived from the base URI when unset
     *     ({@code https} becomes {@code wss}, path {@code /v1/rsocket})
     * @param prefetchCount backpressure buffer size of event streams (default 256)
     * @param timeout per-request timeout of REST calls (default 15s)
     */
    public record Reactive(
        @DefaultValue("true") boolean enabled,
        URI rsocketUri,
        @DefaultValue("256") int prefetchCount,
        @DefaultValue("15s") Duration timeout) {
    }

    /**
     * Resilience4j settings. Instances are registered as {@code tessera} in the circuit breaker,
     * retry and rate limiter registries; an instance with that name already configured through
     * {@code resilience4j-spring-boot3} takes precedence over these values.
     *
     * @param circuitBreaker circuit breaker settings
     * @param retry retry settings
     * @param rateLimiter rate limiter settings
     */
    public record Resilience(
        @DefaultValue CircuitBreaker circuitBreaker,
        @DefaultValue Retry retry,
        @DefaultValue RateLimiter rateLimiter) {
    }

    /**
     * Circuit breaker settings.
     *
     * @param failureRateThreshold failure percentage that opens the breaker (default 50)
     * @param slidingWindowSize number of calls in the count-based sliding window (default 10)
     * @param minimumNumberOfCalls calls needed before the failure rate is computed (default 10)
     * @param waitDurationInOpenState time the breaker stays open before half-opening (default 5s)
     * @param permittedNumberOfCallsInHalfOpenState trial calls while half-open (default 3)
     */
    public record CircuitBreaker(
        @DefaultValue("50") float failureRateThreshold,
        @DefaultValue("10") int slidingWindowSize,
        @DefaultValue("10") int minimumNumberOfCalls,
        @DefaultValue("5s") Duration waitDurationInOpenState,
        @DefaultValue("3") int permittedNumberOfCallsInHalfOpenState) {
    }

    /**
     * Retry settings.
     *
     * @param maxAttempts total attempts including the first call (default 3)
     * @param waitDuration wait between attempts (default 500ms)
     */
    public record Retry(
        @DefaultValue("3") int maxAttempts,
        @DefaultValue("500ms") Duration waitDuration) {
    }

    /**
     * Rate limiter settings.
     *
     * @param limitForPeriod permits per refresh period (default 100)
     * @param limitRefreshPeriod refresh period (default 1s)
     * @param timeoutDuration how long a call waits for a permit (default 2s)
     */
    public record RateLimiter(
        @DefaultValue("100") int limitForPeriod,
        @DefaultValue("1s") Duration limitRefreshPeriod,
        @DefaultValue("2s") Duration timeoutDuration) {
    }

    /**
     * Micrometer settings.
     *
     * @param enabled whether Resilience4j meters for the {@code tessera} instances are bound to
     *     the application's {@code MeterRegistry} (default {@code true})
     */
    public record Metrics(@DefaultValue("true") boolean enabled) {
    }
}
