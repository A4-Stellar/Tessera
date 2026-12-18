package io.tessera.sdk.reactive;

import java.util.Locale;
import java.util.Objects;

/**
 * A control message sent upstream on an RSocket {@code requestChannel} event stream.
 *
 * <p>The wire form matches the text commands understood by {@code api/src/rsocket.rs}:
 * {@code subscribe:<topic>} adds a topic and {@code unsubscribe:<topic>} removes it. A topic
 * matches an event when it appears, case-insensitively, in the event type, the contract ID or
 * the JSON payload. While no topic is subscribed the server sends every event.
 *
 * @param action whether the topic is added or removed
 * @param topic the topic, never blank
 */
public record SubscriptionCommand(Action action, String topic) {

    /** What a {@link SubscriptionCommand} does with its topic. */
    public enum Action {
        /** Start receiving events that match the topic. */
        SUBSCRIBE,
        /** Stop receiving events that match the topic. */
        UNSUBSCRIBE
    }

    /**
     * Validates the command.
     *
     * @param action whether the topic is added or removed
     * @param topic the topic, never blank
     * @throws NullPointerException if {@code action} or {@code topic} is null
     * @throws IllegalArgumentException if {@code topic} is blank or contains a line break
     */
    public SubscriptionCommand {
        Objects.requireNonNull(action, "action");
        Objects.requireNonNull(topic, "topic");
        topic = topic.trim();
        if (topic.isEmpty()) {
            throw new IllegalArgumentException("topic must not be blank");
        }
        if (topic.indexOf('\n') >= 0 || topic.indexOf('\r') >= 0) {
            throw new IllegalArgumentException("topic must not contain line breaks");
        }
    }

    /**
     * Creates a command that adds {@code topic}.
     *
     * @param topic the topic to subscribe to
     * @return the command
     */
    public static SubscriptionCommand subscribe(String topic) {
        return new SubscriptionCommand(Action.SUBSCRIBE, topic);
    }

    /**
     * Creates a command that removes {@code topic}.
     *
     * @param topic the topic to unsubscribe from
     * @return the command
     */
    public static SubscriptionCommand unsubscribe(String topic) {
        return new SubscriptionCommand(Action.UNSUBSCRIBE, topic);
    }

    /**
     * Returns the UTF-8 text carried in the RSocket payload data, e.g. {@code subscribe:transfer}.
     *
     * @return the wire form of this command
     */
    public String toWire() {
        return action.name().toLowerCase(Locale.ROOT) + ":" + topic;
    }

    /**
     * Parses the wire form produced by {@link #toWire()}.
     *
     * @param wire the payload text
     * @return the command
     * @throws IllegalArgumentException if the text is not a {@code subscribe:} or
     *     {@code unsubscribe:} command
     */
    public static SubscriptionCommand fromWire(String wire) {
        Objects.requireNonNull(wire, "wire");
        String text = wire.trim();
        if (text.startsWith("subscribe:")) {
            return subscribe(text.substring("subscribe:".length()));
        }
        if (text.startsWith("unsubscribe:")) {
            return unsubscribe(text.substring("unsubscribe:".length()));
        }
        throw new IllegalArgumentException("not a subscription command: " + wire);
    }
}
