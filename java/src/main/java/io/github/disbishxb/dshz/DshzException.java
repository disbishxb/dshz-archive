package io.github.disbishxb.dshz;

import java.io.IOException;

/** Thrown on any DSHZ archive error. */
public class DshzException extends IOException {

    public DshzException(String message) {
        super(message);
    }

    public DshzException(String message, Throwable cause) {
        super(message, cause);
    }

    static DshzException corrupt(String msg) {
        return new DshzException("corrupt archive: " + msg);
    }
}
