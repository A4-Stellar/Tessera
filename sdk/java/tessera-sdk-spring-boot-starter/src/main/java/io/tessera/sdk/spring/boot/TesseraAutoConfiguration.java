package io.tessera.sdk.spring.boot;

import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerConfig;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import io.github.resilience4j.micrometer.tagged.TaggedCircuitBreakerMetrics;
import io.github.resilience4j.micrometer.tagged.TaggedRateLimiterMetrics;
import io.github.resilience4j.micrometer.tagged.TaggedRetryMetrics;
import io.github.resilience4j.ratelimiter.RateLimiter;
import io.github.resilience4j.ratelimiter.RateLimiterConfig;
import io.github.resilience4j.ratelimiter.RateLimiterRegistry;
import io.github.resilience4j.retry.Retry;
import io.github.resilience4j.retry.RetryConfig;
import io.github.resilience4j.retry.RetryRegistry;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.binder.MeterBinder;
import io.tessera.sdk.TesseraClient;
import io.tessera.sdk.TesseraClientConfig;
import io.tessera.sdk.reactive.TesseraReactiveClient;
import io.tessera.sdk.reactive.TesseraReactiveClientConfig;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.client.WebClient;

/**
 * Auto-configures the Tessera clients from {@link TesseraProperties}.
 *
 * <p>Registers, unless the application already defines a bean of the same type or name:
 * <ul>
 *   <li>{@link TesseraClient}: the blocking / {@code CompletableFuture} client;</li>
 *   <li>{@link TesseraReactiveClient}: the WebFlux + RSocket client, built on the application's
 *       {@code WebClient.Builder} when Spring Boot provides one (so HTTP client observations are
 *       recorded), decorated with the {@code tessera} circuit breaker, retry and rate limiter;</li>
 *   <li>{@link CircuitBreakerRegistry}, {@link RetryRegistry} and {@link RateLimiterRegistry},
 *       when {@code resilience4j-spring-boot3} has not already provided them;</li>
 *   <li>a {@link MeterBinder} publishing the Resilience4j meters ({@code resilience4j.*}) to
 *       Micrometer, when {@code tessera.metrics.enabled} is not {@code false}.</li>
 * </ul>
 * Everything is switched off with {@code tessera.enabled=false}; the reactive client alone with
 * {@code tessera.reactive.enabled=false}.
 */
@AutoConfiguration(afterName = {
    "io.github.resilience4j.springboot3.circuitbreaker.autoconfigure.CircuitBreakerAutoConfiguration",
    "io.github.resilience4j.springboot3.retry.autoconfigure.RetryAutoConfiguration",
    "io.github.resilience4j.springboot3.ratelimiter.autoconfigure.RateLimiterAutoConfiguration",
    "org.springframework.boot.autoconfigure.web.reactive.function.client.WebClientAutoConfiguration"
})
@ConditionalOnClass(TesseraClient.class)
@ConditionalOnProperty(prefix = "tessera", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(TesseraProperties.class)
public class TesseraAutoConfiguration {

    /** Name of the Resilience4j instances used by the reactive client. */
    public static final String INSTANCE_NAME = "tessera";

    /** Bean name of the reactive client's circuit breaker. */
    public static final String CIRCUIT_BREAKER_BEAN = "tesseraCircuitBreaker";

    /** Bean name of the reactive client's retry. */
    public static final String RETRY_BEAN = "tesseraRetry";

    /** Bean name of the reactive client's rate limiter. */
    public static final String RATE_LIMITER_BEAN = "tesseraRateLimiter";

    /** Creates the auto-configuration; instantiated by Spring. */
    public TesseraAutoConfiguration() {
    }

    /**
     * The blocking / asynchronous Tessera client.
     *
     * @param properties bound {@code tessera.*} settings
     * @return the client
     */
    @Bean
    @ConditionalOnMissingBean
    public TesseraClient tesseraClient(TesseraProperties properties) {
        TesseraClientConfig.Builder config = TesseraClientConfig.builder()
            .baseUri(properties.baseUri())
            .timeout(properties.timeout())
            .maxRetries(properties.maxRetries());
        if (hasText(properties.authToken())) {
            config.authToken(properties.authToken());
        }
        return TesseraClient.create(config.build());
    }

    static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    /** Reactive client and its Resilience4j instances. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass({TesseraReactiveClient.class, WebClient.class, CircuitBreaker.class})
    @ConditionalOnProperty(prefix = "tessera.reactive", name = "enabled", havingValue = "true",
        matchIfMissing = true)
    static class ReactiveConfiguration {

        @Bean
        @ConditionalOnMissingBean
        CircuitBreakerRegistry tesseraCircuitBreakerRegistry() {
            return CircuitBreakerRegistry.ofDefaults();
        }

        @Bean
        @ConditionalOnMissingBean
        RetryRegistry tesseraRetryRegistry() {
            return RetryRegistry.ofDefaults();
        }

        @Bean
        @ConditionalOnMissingBean
        RateLimiterRegistry tesseraRateLimiterRegistry() {
            return RateLimiterRegistry.ofDefaults();
        }

        @Bean(CIRCUIT_BREAKER_BEAN)
        @ConditionalOnMissingBean(name = CIRCUIT_BREAKER_BEAN)
        CircuitBreaker tesseraCircuitBreaker(CircuitBreakerRegistry registry, TesseraProperties properties) {
            TesseraProperties.CircuitBreaker p = properties.resilience().circuitBreaker();
            // Returns the existing instance when resilience4j-spring-boot3 already configured one.
            return registry.circuitBreaker(INSTANCE_NAME, CircuitBreakerConfig.custom()
                .failureRateThreshold(p.failureRateThreshold())
                .slidingWindowSize(p.slidingWindowSize())
                .minimumNumberOfCalls(p.minimumNumberOfCalls())
                .waitDurationInOpenState(p.waitDurationInOpenState())
                .permittedNumberOfCallsInHalfOpenState(p.permittedNumberOfCallsInHalfOpenState())
                .build());
        }

        @Bean(RETRY_BEAN)
        @ConditionalOnMissingBean(name = RETRY_BEAN)
        Retry tesseraRetry(RetryRegistry registry, TesseraProperties properties) {
            TesseraProperties.Retry p = properties.resilience().retry();
            return registry.retry(INSTANCE_NAME, RetryConfig.custom()
                .maxAttempts(p.maxAttempts())
                .waitDuration(p.waitDuration())
                .build());
        }

        @Bean(RATE_LIMITER_BEAN)
        @ConditionalOnMissingBean(name = RATE_LIMITER_BEAN)
        RateLimiter tesseraRateLimiter(RateLimiterRegistry registry, TesseraProperties properties) {
            TesseraProperties.RateLimiter p = properties.resilience().rateLimiter();
            return registry.rateLimiter(INSTANCE_NAME, RateLimiterConfig.custom()
                .limitForPeriod(p.limitForPeriod())
                .limitRefreshPeriod(p.limitRefreshPeriod())
                .timeoutDuration(p.timeoutDuration())
                .build());
        }

        @Bean
        @ConditionalOnMissingBean
        TesseraReactiveClient tesseraReactiveClient(
                TesseraProperties properties,
                @Qualifier(CIRCUIT_BREAKER_BEAN) CircuitBreaker circuitBreaker,
                @Qualifier(RETRY_BEAN) Retry retry,
                @Qualifier(RATE_LIMITER_BEAN) RateLimiter rateLimiter,
                ObjectProvider<WebClient.Builder> webClientBuilder) {
            TesseraProperties.Reactive reactive = properties.reactive();
            TesseraReactiveClientConfig.Builder config = TesseraReactiveClientConfig.builder()
                .baseUri(properties.baseUri())
                .rsocketUri(reactive.rsocketUri())
                .prefetchCount(reactive.prefetchCount())
                .timeout(reactive.timeout())
                .authToken(properties.authToken())
                .circuitBreaker(circuitBreaker)
                .retry(retry)
                .rateLimiter(rateLimiter);

            WebClient.Builder builder = webClientBuilder.getIfAvailable();
            if (builder != null) {
                // Same base URL and headers the client would set up itself, but on Boot's
                // builder so its codecs and HTTP client observations apply.
                builder.baseUrl(properties.baseUri().toString().replaceAll("/+$", "") + "/v1")
                    .defaultHeader(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE);
                if (hasText(properties.authToken())) {
                    builder.defaultHeader(HttpHeaders.AUTHORIZATION, "Bearer " + properties.authToken());
                }
                config.webClient(builder.build());
            }
            return new TesseraReactiveClient(config.build());
        }

        /** Resilience4j meters for Micrometer. */
        @Configuration(proxyBeanMethods = false)
        @ConditionalOnClass({MeterRegistry.class, TaggedCircuitBreakerMetrics.class})
        @ConditionalOnProperty(prefix = "tessera.metrics", name = "enabled", havingValue = "true",
            matchIfMissing = true)
        static class MetricsConfiguration {

            @Bean
            @ConditionalOnMissingBean(name = "tesseraResilienceMeterBinder")
            MeterBinder tesseraResilienceMeterBinder(
                    CircuitBreakerRegistry circuitBreakers,
                    RetryRegistry retries,
                    RateLimiterRegistry rateLimiters) {
                return meterRegistry -> {
                    TaggedCircuitBreakerMetrics.ofCircuitBreakerRegistry(circuitBreakers).bindTo(meterRegistry);
                    TaggedRetryMetrics.ofRetryRegistry(retries).bindTo(meterRegistry);
                    TaggedRateLimiterMetrics.ofRateLimiterRegistry(rateLimiters).bindTo(meterRegistry);
                };
            }
        }
    }
}
