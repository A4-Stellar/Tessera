package io.tessera.sdk.reactive;

import static org.junit.jupiter.api.Assertions.assertFalse;

import io.tessera.sdk.model.TesseraEvent;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import reactor.core.publisher.Flux;

/**
 * Wire-compatibility checks against a live or containerised tessera-api.
 *
 * <p>Skipped unless {@code TESSERA_LIVE_API_URL} is set, e.g.
 * {@code TESSERA_LIVE_API_URL=http://localhost:8080 mvn -pl tessera-java-sdk test}.
 * Optional variables:
 * <ul>
 *   <li>{@code TESSERA_LIVE_RSOCKET_URL}: overrides the derived {@code ws://…/v1/rsocket}.</li>
 *   <li>{@code TESSERA_LIVE_STREAM_SECONDS}: how long each stream is observed (default 10).</li>
 *   <li>{@code TESSERA_LIVE_EXPECT_EVENTS=true}: fail when no event arrives in that window
 *       (use when the indexer is ingesting).</li>
 *   <li>{@code TESSERA_LIVE_TOPIC}: topic used for the topic-filtered streams
 *       (default {@code transfer}).</li>
 * </ul>
 * Without {@code TESSERA_LIVE_EXPECT_EVENTS} a stream passes when it connects, completes the
 * RSocket handshake and stays error-free for the whole window.
 */
@EnabledIfEnvironmentVariable(named = "TESSERA_LIVE_API_URL", matches = ".+")
class TesseraReactiveClientLiveTest {
    private TesseraReactiveClient client;
    private Duration window;
    private boolean expectEvents;
    private String topic;

    @BeforeEach
    void connect() {
        TesseraReactiveClientConfig.Builder config = TesseraReactiveClientConfig.builder()
            .baseUri(URI.create(System.getenv("TESSERA_LIVE_API_URL")));
        String rsocketUrl = System.getenv("TESSERA_LIVE_RSOCKET_URL");
        if (rsocketUrl != null && !rsocketUrl.isBlank()) {
            config.rsocketUri(URI.create(rsocketUrl));
        }
        client = new TesseraReactiveClient(config.build());

        String seconds = System.getenv("TESSERA_LIVE_STREAM_SECONDS");
        window = Duration.ofSeconds(seconds == null || seconds.isBlank() ? 10 : Long.parseLong(seconds));
        expectEvents = Boolean.parseBoolean(System.getenv("TESSERA_LIVE_EXPECT_EVENTS"));
        String t = System.getenv("TESSERA_LIVE_TOPIC");
        topic = t == null || t.isBlank() ? "transfer" : t;
    }

    @AfterEach
    void close() {
        client.close();
    }

    private void observe(Flux<TesseraEvent> stream) {
        List<TesseraEvent> events = stream
            .take(window)
            .collectList()
            .block(window.plusSeconds(30));
        if (expectEvents) {
            assertFalse(events == null || events.isEmpty(), "no event received within " + window);
        }
    }

    @Test
    void requestStreamAllEvents() {
        observe(client.streamEvents());
    }

    @Test
    void requestStreamOneTopic() {
        observe(client.streamEvents(topic));
    }

    @Test
    void requestChannelSubscribe() {
        observe(client.streamEvents(Flux.just(SubscriptionCommand.subscribe(topic))
            .concatWith(Flux.never())));
    }
}
