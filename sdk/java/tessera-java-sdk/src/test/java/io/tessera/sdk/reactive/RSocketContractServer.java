package io.tessera.sdk.reactive;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.rsocket.Payload;
import io.rsocket.RSocket;
import io.rsocket.SocketAcceptor;
import io.rsocket.core.RSocketServer;
import io.rsocket.transport.netty.server.CloseableChannel;
import io.rsocket.transport.netty.server.WebsocketServerTransport;
import io.rsocket.util.DefaultPayload;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BooleanSupplier;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Sinks;

/**
 * In-process RSocket-over-WebSocket server that implements the event-stream contract of
 * {@code api/src/rsocket.rs}, so {@link TesseraReactiveClient} can be exercised over a real
 * network connection and real RSocket framing without a running tessera-api.
 *
 * <p>Contract mirrored from the Rust handler:
 * <ul>
 *   <li>{@code requestStream}: the payload text (optionally prefixed {@code requestStream:} or
 *       {@code subscribe:}) is one topic; an empty payload subscribes to nothing.</li>
 *   <li>{@code requestChannel}: every inbound payload is a {@code subscribe:<topic>},
 *       {@code unsubscribe:<topic>} or bare-topic command.</li>
 *   <li>While no topic is subscribed every event is sent; otherwise an event is sent when any
 *       topic appears, case-insensitively, in its {@code event_type}, {@code contract} or JSON
 *       {@code data} ({@code matches_subscription}).</li>
 *   <li>Each event is the serde JSON of {@code models::Event}.</li>
 * </ul>
 */
final class RSocketContractServer implements AutoCloseable {
    private static final ObjectMapper JSON = new ObjectMapper();

    private final Sinks.Many<String> bus = Sinks.many().multicast().directBestEffort();
    private final List<String> commands = new CopyOnWriteArrayList<>();
    private final CloseableChannel channel;

    RSocketContractServer() {
        RSocket responder = new RSocket() {
            @Override
            public Flux<Payload> requestStream(Payload payload) {
                Set<String> subscriptions = ConcurrentHashMap.newKeySet();
                String text = readAndRelease(payload).trim();
                for (String prefix : List.of("requestStream:", "subscribe:")) {
                    if (text.startsWith(prefix)) {
                        text = text.substring(prefix.length()).trim();
                    }
                }
                commands.add("requestStream:" + text);
                if (!text.isEmpty()) {
                    subscriptions.add(text);
                }
                return events(subscriptions);
            }

            @Override
            public Flux<Payload> requestChannel(Publisher<Payload> payloads) {
                Set<String> subscriptions = ConcurrentHashMap.newKeySet();
                Flux<Payload> inbound = Flux.from(payloads)
                    .map(RSocketContractServer::readAndRelease)
                    .doOnNext(command -> apply(subscriptions, command))
                    .then()
                    .thenMany(Flux.<Payload>empty());
                // Completing the inbound side only half-closes the channel; events keep flowing.
                return Flux.merge(inbound, events(subscriptions));
            }
        };

        this.channel = RSocketServer.create(SocketAcceptor.with(responder))
            .bind(WebsocketServerTransport.create("localhost", 0))
            .block(Duration.ofSeconds(10));
    }

    /** {@code ws://localhost:<port>/v1/rsocket}. */
    URI rsocketUri() {
        return URI.create("ws://localhost:" + channel.address().getPort() + "/v1/rsocket");
    }

    /** Commands received so far, in order, e.g. {@code subscribe:transfer}. */
    List<String> commands() {
        return List.copyOf(commands);
    }

    /** Pushes an event shaped like the Rust {@code models::Event} serde output. */
    void publish(long id, String contract, String eventType, long ledger, JsonNode data) {
        ObjectNode event = JSON.createObjectNode();
        event.put("id", id);
        event.put("contract", contract);
        event.put("event_type", eventType);
        event.put("ledger", ledger);
        event.put("timestamp", "2026-12-18T00:00:00Z");
        event.set("data", data == null ? JSON.createObjectNode() : data);
        publishRaw(event.toString());
    }

    /** Pushes an arbitrary payload text to every open stream. */
    synchronized void publishRaw(String text) {
        Sinks.EmitResult result = bus.tryEmitNext(text);
        if (result.isFailure()) {
            throw new AssertionError("could not publish event: " + result);
        }
    }

    /** Waits until {@code n} streams are listening for events. */
    void awaitSubscribers(int n) {
        await(() -> bus.currentSubscriberCount() >= n, "subscribers >= " + n);
    }

    /** Waits until {@code n} commands have been received. */
    void awaitCommands(int n) {
        await(() -> commands.size() >= n, "commands >= " + n);
    }

    private Flux<Payload> events(Set<String> subscriptions) {
        return bus.asFlux()
            .filter(json -> matches(json, subscriptions))
            .map(DefaultPayload::create);
    }

    private void apply(Set<String> subscriptions, String command) {
        String text = command.trim();
        if (text.startsWith("subscribe:")) {
            subscriptions.add(text.substring("subscribe:".length()).trim());
        } else if (text.startsWith("requestStream:")) {
            subscriptions.add(text.substring("requestStream:".length()).trim());
        } else if (text.startsWith("unsubscribe:")) {
            subscriptions.remove(text.substring("unsubscribe:".length()).trim());
        } else if (!text.isEmpty()) {
            subscriptions.add(text);
        }
        // Recorded after the change is applied, so awaitCommands() implies it took effect.
        commands.add(text);
    }

    private static boolean matches(String json, Set<String> subscriptions) {
        if (subscriptions.isEmpty()) {
            return true;
        }
        JsonNode event;
        try {
            event = JSON.readTree(json);
        } catch (Exception e) {
            return true; // not an event: let the client see it
        }
        String type = event.path("event_type").asText("").toLowerCase(Locale.ROOT);
        String contract = event.path("contract").asText("").toLowerCase(Locale.ROOT);
        String data = event.path("data").toString().toLowerCase(Locale.ROOT);
        for (String sub : subscriptions) {
            String topic = sub.toLowerCase(Locale.ROOT);
            if (type.contains(topic) || contract.contains(topic) || data.contains(topic)) {
                return true;
            }
        }
        return false;
    }

    private static String readAndRelease(Payload payload) {
        try {
            return payload.getDataUtf8();
        } finally {
            payload.release();
        }
    }

    private static void await(BooleanSupplier condition, String what) {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what);
            }
            try {
                Thread.sleep(10);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError("interrupted waiting for " + what, e);
            }
        }
    }

    @Override
    public void close() {
        bus.tryEmitComplete();
        channel.dispose();
    }
}
