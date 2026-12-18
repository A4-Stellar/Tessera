/**
 * Spring Boot auto-configuration for the Tessera Java SDK.
 *
 * <p>Adding {@code tessera-sdk-spring-boot-starter} to a Spring Boot 3 application registers a
 * {@link io.tessera.sdk.TesseraClient}, a {@link io.tessera.sdk.reactive.TesseraReactiveClient},
 * Resilience4j circuit breaker, retry and rate limiter instances named {@code tessera}, and
 * Micrometer meters for them, all configured under the {@code tessera.*} prefix described by
 * {@link io.tessera.sdk.spring.boot.TesseraProperties}.
 */
package io.tessera.sdk.spring.boot;
