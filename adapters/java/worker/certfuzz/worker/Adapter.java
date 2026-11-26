// SPDX-License-Identifier: Apache-2.0
package certfuzz.worker;

/**
 * An X.509 stack under test, the Java form of the Rust {@code certfuzz_adapter::Adapter}. The worker calls
 * {@link #handshake} once, then {@link #run} once per request, in order, on one thread.
 *
 * <p>The worker never passes a request for an operation the handshake does not declare (it answers Unsupported
 * itself). An {@link Exception} (or any other non-{@link Error} throwable) thrown by {@code run} is a Reject of class
 * Other whose detail names the exception class and message and those of its causes; an {@link Error} is a crash: the
 * worker prints its stack trace, sends ERROR and exits with status 70.
 */
public interface Adapter {
    /**
     * Describe the target and what it can do.
     *
     * @return the declaration
     */
    Handshake handshake();

    /**
     * Answer one request.
     *
     * @param request the request
     * @return the verdict, never null
     * @throws Exception a rejection of the request, reported with its class
     */
    Verdict run(Request request) throws Exception;
}
