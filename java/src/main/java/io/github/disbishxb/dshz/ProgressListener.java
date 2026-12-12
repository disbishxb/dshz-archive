package io.github.disbishxb.dshz;

/** Progress / message callback for long operations. */
public interface ProgressListener {

    void onMessage(String message);

    ProgressListener NONE = message -> { };
}
