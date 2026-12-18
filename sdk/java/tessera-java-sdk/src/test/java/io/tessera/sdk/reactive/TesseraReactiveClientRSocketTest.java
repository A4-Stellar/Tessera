package io.tessera.sdk.reactive;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import io.github.resilience4j.retry.Retry;
import io.github.resilience4j.retry.RetryConfig;
import io.tessera.sdk.TesseraSerializationException;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Sinks;
import reactor.test.StepVerifier;

/**
 * End-to-end RSocket tests: {@link TesseraReactiveClient} talks real RSocket framing over a
 * WebSocket to {@link RSocketContractServer}, which implements the {@code api/src/rsocket.rs}
 * subscription contract. No stubs replace the client's transport.
 */
class TesseraReactiveClientRSocketTest {
    private static final String CONTRACT = "CBMCWLSQSWUTLUJFCNBHNBSXMUM3XU7NAQ5TSNERW4HA4ZZBYHLG4ECZ";
    private static final Duration TIMEOUT = Duration.ofSeconds(15);

    private RSocketContractServer server;
    private TesseraReactiveClient client;

    @BeforeEach
    void start() {
        server = new RSocketContractServer();
        client = new TesseraReactiveClient(TesseraReactiveClientConfig.builder()
            .baseUri(URI.create("http://localhost:8080"))
            .rsocketUri(server.rsocketUri())
            .prefetchCount(64)
            // One attempt: a resubscribe would hide wire errors behind a fresh stream.
            .retry(Retry.of("rsocket-test", RetryConfig.custom().maxAttempts(1).build()))
            .build());
    }

    @AfterEach
    void stop() {
        client.close();
        server.close();
    }

    private void publish(long id, String type) {
        server.publish(id, CONTRACT, type, 3_500_000L + id,
            JsonNodeFactory.instance.objectNode().put("amount", "25000"));
    }

    @Test
    @DisplayName("requestStream with one topic receives only matching events, decoded")
    void requestStreamSingleTopic() {
        StepVerifier.create(client.streamEvents("transfer"))
            .then(() -> {
                server.awaitSubscribers(1);
                publish(1, "transfer");
                publish(2, "mint");
                publish(3, "Transfer");
            })
            .assertNext(e -> {
                assertEquals(1L, e.id());
                assertEquals("transfer", e.eventType());
                assertEquals(CONTRACT, e.contract());
                assertEquals(3_500_001L, e.ledger());
                assertEquals("25000", e.data().path("amount").asText());
            })
            .assertNext(e -> assertEquals(3L, e.id()))
            .thenCancel()
            .verify(TIMEOUT);

        assertEquals(List.of("requestStream:transfer"), server.commands());
    }

    @Test
    @DisplayName("requestStream with no topics sends an empty payload and receives every event")
    void requestStreamAllEvents() {
        StepVerifier.create(client.streamEvents())
            .then(() -> {
                server.awaitSubscribers(1);
                publish(1, "transfer");
                publish(2, "mint");
            })
            .assertNext(e -> assertEquals(1L, e.id()))
            .assertNext(e -> assertEquals(2L, e.id()))
            .thenCancel()
            .verify(TIMEOUT);

        assertEquals(List.of("requestStream:"), server.commands());
    }

    @Test
    @DisplayName("topics match case-insensitively on contract id and payload")
    void requestStreamMatchesContractAndData() {
        StepVerifier.create(client.streamEvents(CONTRACT.toLowerCase()))
            .then(() -> {
                server.awaitSubscribers(1);
                server.publish(7, "OTHERCONTRACT", "transfer", 1L,
                    JsonNodeFactory.instance.objectNode().put("note", "unrelated"));
                publish(8, "dividend");
            })
            .assertNext(e -> assertEquals(8L, e.id()))
            .thenCancel()
            .verify(TIMEOUT);
    }

    @Test
    @DisplayName("several topics open a requestChannel with one subscribe command each")
    void multipleTopicsUseRequestChannel() {
        StepVerifier.create(client.streamEvents("transfer", "mint", "transfer"))
            .then(() -> {
                server.awaitCommands(2);
                server.awaitSubscribers(1);
                publish(1, "burn");
                publish(2, "mint");
                publish(3, "transfer");
            })
            .assertNext(e -> assertEquals(2L, e.id()))
            .assertNext(e -> assertEquals(3L, e.id()))
            .thenCancel()
            .verify(TIMEOUT);

        assertEquals(List.of("subscribe:transfer", "subscribe:mint"), server.commands());
    }

    @Test
    @DisplayName("requestChannel adds and removes topics while the stream is open")
    void requestChannelBidirectional() {
        Sinks.Many<SubscriptionCommand> commands = Sinks.many().unicast().onBackpressureBuffer();

        StepVerifier.create(client.streamEvents(commands.asFlux()))
            .then(() -> {
                commands.tryEmitNext(SubscriptionCommand.subscribe("transfer"));
                server.awaitCommands(1);
                server.awaitSubscribers(1);
                publish(1, "transfer");
                publish(2, "mint");
            })
            .assertNext(e -> assertEquals(1L, e.id()))
            .then(() -> {
                commands.tryEmitNext(SubscriptionCommand.subscribe("mint"));
                server.awaitCommands(2);
                publish(3, "mint");
            })
            .assertNext(e -> assertEquals(3L, e.id()))
            .then(() -> {
                commands.tryEmitNext(SubscriptionCommand.unsubscribe("transfer"));
                server.awaitCommands(3);
                publish(4, "transfer");
                publish(5, "mint");
            })
            .assertNext(e -> assertEquals(5L, e.id()))
            .then(() -> {
                // Half-close: completing the command stream must not end the event stream.
                commands.tryEmitComplete();
                publish(6, "mint");
            })
            .assertNext(e -> assertEquals(6L, e.id()))
            .thenCancel()
            .verify(TIMEOUT);

        assertEquals(
            List.of("subscribe:transfer", "subscribe:mint", "unsubscribe:transfer"),
            server.commands());
    }

    @Test
    @DisplayName("an undecodable frame surfaces as TesseraSerializationException")
    void undecodableFrameIsSerializationError() {
        StepVerifier.create(client.streamEvents())
            .then(() -> {
                server.awaitSubscribers(1);
                server.publishRaw("not json");
            })
            .expectError(TesseraSerializationException.class)
            .verify(TIMEOUT);
    }

    @Test
    @DisplayName("SubscriptionCommand wire form round-trips and rejects bad topics")
    void subscriptionCommandWireForm() {
        assertEquals("subscribe:transfer", SubscriptionCommand.subscribe(" transfer ").toWire());
        assertEquals("unsubscribe:mint", SubscriptionCommand.unsubscribe("mint").toWire());
        assertEquals(SubscriptionCommand.unsubscribe("mint"),
            SubscriptionCommand.fromWire("unsubscribe:mint"));
        assertThrows(IllegalArgumentException.class, () -> SubscriptionCommand.subscribe("  "));
        assertThrows(IllegalArgumentException.class, () -> SubscriptionCommand.subscribe("a\nb"));
        assertThrows(IllegalArgumentException.class, () -> SubscriptionCommand.fromWire("noop:x"));
    }
}
