package io.tessera.sdk.spring.boot;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerConfig;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import io.github.resilience4j.ratelimiter.RateLimiter;
import io.github.resilience4j.ratelimiter.RateLimiterRegistry;
import io.github.resilience4j.retry.Retry;
import io.github.resilience4j.retry.RetryRegistry;
import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.binder.MeterBinder;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.tessera.sdk.TesseraClient;
import io.tessera.sdk.reactive.TesseraReactiveClient;
import io.tessera.sdk.reactive.TesseraReactiveClientConfig;
import java.net.URI;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.web.reactive.function.client.WebClient;

class TesseraAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(TesseraAutoConfiguration.class));

    @Test
    void registersClientsWithDefaults() {
        runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).hasSingleBean(TesseraClient.class);
            assertThat(context).hasSingleBean(TesseraReactiveClient.class);
            assertThat(context).hasSingleBean(CircuitBreakerRegistry.class);
            assertThat(context).hasSingleBean(RetryRegistry.class);
            assertThat(context).hasSingleBean(RateLimiterRegistry.class);
            assertThat(context).hasSingleBean(MeterBinder.class);

            TesseraClient client = context.getBean(TesseraClient.class);
            assertThat(client.config().baseUri()).isEqualTo(URI.create("http://localhost:8080"));
            assertThat(client.config().timeout()).isEqualTo(Duration.ofSeconds(30));
            assertThat(client.config().maxRetries()).isEqualTo(3);

            TesseraReactiveClientConfig reactive = context.getBean(TesseraReactiveClient.class).config();
            assertThat(reactive.rsocketUri()).isEqualTo(URI.create("ws://localhost:8080/v1/rsocket"));
            assertThat(reactive.prefetchCount()).isEqualTo(256);
            assertThat(reactive.timeout()).isEqualTo(Duration.ofSeconds(15));
            // No WebClient.Builder bean in this context: the client builds its own.
            assertThat(reactive.webClient()).isNull();

            CircuitBreaker breaker = context.getBean(TesseraAutoConfiguration.CIRCUIT_BREAKER_BEAN,
                CircuitBreaker.class);
            assertThat(breaker.getName()).isEqualTo(TesseraAutoConfiguration.INSTANCE_NAME);
            assertThat(breaker.getCircuitBreakerConfig().getFailureRateThreshold()).isEqualTo(50f);
            assertThat(reactive.circuitBreaker()).isSameAs(breaker);
        });
    }

    @Test
    void bindsApplicationProperties() {
        runner.withPropertyValues(
                "tessera.base-uri=https://api.tessera.example.com",
                "tessera.auth-token=secret",
                "tessera.timeout=5s",
                "tessera.max-retries=1",
                "tessera.reactive.rsocket-uri=wss://stream.tessera.example.com/v1/rsocket",
                "tessera.reactive.prefetch-count=32",
                "tessera.reactive.timeout=3s",
                "tessera.resilience.circuit-breaker.failure-rate-threshold=25",
                "tessera.resilience.circuit-breaker.sliding-window-size=20",
                "tessera.resilience.circuit-breaker.minimum-number-of-calls=4",
                "tessera.resilience.circuit-breaker.wait-duration-in-open-state=30s",
                "tessera.resilience.retry.max-attempts=5",
                "tessera.resilience.retry.wait-duration=50ms",
                "tessera.resilience.rate-limiter.limit-for-period=7",
                "tessera.resilience.rate-limiter.limit-refresh-period=2s")
            .run(context -> {
                assertThat(context).hasNotFailed();

                TesseraClient client = context.getBean(TesseraClient.class);
                assertThat(client.config().baseUri()).isEqualTo(URI.create("https://api.tessera.example.com"));
                assertThat(client.config().timeout()).isEqualTo(Duration.ofSeconds(5));
                assertThat(client.config().maxRetries()).isEqualTo(1);
                assertThat(client.config().authToken()).contains("secret");

                TesseraReactiveClientConfig reactive = context.getBean(TesseraReactiveClient.class).config();
                assertThat(reactive.baseUri()).isEqualTo(URI.create("https://api.tessera.example.com"));
                assertThat(reactive.rsocketUri())
                    .isEqualTo(URI.create("wss://stream.tessera.example.com/v1/rsocket"));
                assertThat(reactive.prefetchCount()).isEqualTo(32);
                assertThat(reactive.timeout()).isEqualTo(Duration.ofSeconds(3));
                assertThat(reactive.authToken()).isEqualTo("secret");

                CircuitBreakerConfig breaker = reactive.circuitBreaker().getCircuitBreakerConfig();
                assertThat(breaker.getFailureRateThreshold()).isEqualTo(25f);
                assertThat(breaker.getSlidingWindowSize()).isEqualTo(20);
                assertThat(breaker.getMinimumNumberOfCalls()).isEqualTo(4);

                Retry retry = context.getBean(TesseraAutoConfiguration.RETRY_BEAN, Retry.class);
                assertThat(retry.getRetryConfig().getMaxAttempts()).isEqualTo(5);
                assertThat(reactive.retry()).isSameAs(retry);

                RateLimiter limiter = context.getBean(TesseraAutoConfiguration.RATE_LIMITER_BEAN,
                    RateLimiter.class);
                assertThat(limiter.getRateLimiterConfig().getLimitForPeriod()).isEqualTo(7);
                assertThat(limiter.getRateLimiterConfig().getLimitRefreshPeriod())
                    .isEqualTo(Duration.ofSeconds(2));
                assertThat(reactive.rateLimiter()).isSameAs(limiter);
            });
    }

    @Test
    void disabledEntirely() {
        runner.withPropertyValues("tessera.enabled=false").run(context -> {
            assertThat(context).doesNotHaveBean(TesseraClient.class);
            assertThat(context).doesNotHaveBean(TesseraReactiveClient.class);
            assertThat(context).doesNotHaveBean(MeterBinder.class);
        });
    }

    @Test
    void reactiveClientCanBeDisabled() {
        runner.withPropertyValues("tessera.reactive.enabled=false").run(context -> {
            assertThat(context).hasSingleBean(TesseraClient.class);
            assertThat(context).doesNotHaveBean(TesseraReactiveClient.class);
        });
    }

    @Test
    void reactiveClientSkippedWithoutWebFlux() {
        runner.withClassLoader(new FilteredClassLoader(WebClient.class)).run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).hasSingleBean(TesseraClient.class);
            assertThat(context).doesNotHaveBean(TesseraReactiveClient.class);
        });
    }

    @Test
    void userBeansTakePrecedence() {
        TesseraReactiveClient own = TesseraReactiveClient.create(URI.create("http://own:9000"));
        runner.withBean(TesseraReactiveClient.class, () -> own).run(context -> {
            assertThat(context).hasSingleBean(TesseraReactiveClient.class);
            assertThat(context.getBean(TesseraReactiveClient.class)).isSameAs(own);
        });
    }

    @Test
    void existingResilience4jInstanceIsReused() {
        CircuitBreakerRegistry registry = CircuitBreakerRegistry.ofDefaults();
        CircuitBreaker configured = registry.circuitBreaker(TesseraAutoConfiguration.INSTANCE_NAME,
            CircuitBreakerConfig.custom().failureRateThreshold(80f).build());

        runner.withBean(CircuitBreakerRegistry.class, () -> registry).run(context -> {
            assertThat(context).hasSingleBean(CircuitBreakerRegistry.class);
            assertThat(context.getBean(TesseraReactiveClient.class).circuitBreaker()).isSameAs(configured);
            assertThat(configured.getCircuitBreakerConfig().getFailureRateThreshold()).isEqualTo(80f);
        });
    }

    @Test
    void usesBootWebClientBuilderWhenPresent() {
        runner.withBean(WebClient.Builder.class, WebClient::builder).run(context -> {
            assertThat(context.getBean(TesseraReactiveClient.class).config().webClient()).isNotNull();
        });
    }

    @Test
    void bindsResilience4jMetricsToMicrometer() {
        runner.run(context -> {
            SimpleMeterRegistry meters = new SimpleMeterRegistry();
            context.getBean(MeterBinder.class).bindTo(meters);

            assertThat(hasTesseraMeter(meters, "resilience4j.circuitbreaker")).isTrue();
            assertThat(hasTesseraMeter(meters, "resilience4j.retry")).isTrue();
            assertThat(hasTesseraMeter(meters, "resilience4j.ratelimiter")).isTrue();
        });
    }

    @Test
    void metricsCanBeDisabled() {
        runner.withPropertyValues("tessera.metrics.enabled=false").run(context -> {
            assertThat(context).hasSingleBean(TesseraReactiveClient.class);
            assertThat(context).doesNotHaveBean(MeterBinder.class);
        });
    }

    private static boolean hasTesseraMeter(SimpleMeterRegistry meters, String prefix) {
        for (Meter meter : meters.getMeters()) {
            if (meter.getId().getName().startsWith(prefix)
                    && TesseraAutoConfiguration.INSTANCE_NAME.equals(meter.getId().getTag("name"))) {
                return true;
            }
        }
        return false;
    }
}
