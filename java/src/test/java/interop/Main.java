package interop;

import io.github.disbishxb.dshz.Archive;
import io.github.disbishxb.dshz.Dshz;
import io.github.disbishxb.dshz.Entry;
import io.github.disbishxb.dshz.ProgressListener;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/** Command-line runner used by tools/test-interop-java.sh. */
public final class Main {

    public static void main(String[] args) throws Exception {
        String cmd = args[0];
        switch (cmd) {
            case "extract": {
                File archive = new File(args[1]);
                String pw = args[2].equals("-") ? null : args[2];
                File dest = new File(args[3]);
                try (Archive a = Dshz.open(archive, pw)) {
                    a.extractAll(dest, m -> System.err.println(m));
                }
                break;
            }
            case "create": {
                File archive = new File(args[1]);
                long vol = Long.parseLong(args[2]);
                String pw = args[3].equals("-") ? null : args[3];
                List<File> inputs = new ArrayList<>();
                for (int i = 4; i < args.length; i++) {
                    inputs.add(new File(args[i]));
                }
                Dshz.CreateOptions o = new Dshz.CreateOptions();
                o.volumeSize = vol;
                o.password = pw == null ? null : pw.toCharArray();
                Dshz.create(archive, inputs, o, m -> System.err.println(m));
                break;
            }
            case "list": {
                String pw = args.length > 2 && !args[2].equals("-") ? args[2] : null;
                try (Archive a = Dshz.open(new File(args[1]), pw)) {
                    for (Entry e : a.entries()) {
                        System.out.println(e.path);
                    }
                }
                break;
            }
            case "test": {
                String pw = args.length > 2 && !args[2].equals("-") ? args[2] : null;
                Archive.TestResult t = Dshz.test(new File(args[1]), pw, ProgressListener.NONE);
                if (!t.badVolumes.isEmpty()) {
                    System.err.println("bad volumes " + t.badVolumes);
                    System.exit(1);
                }
                System.out.println("ok " + t.files + " entries, " + t.bytes + " bytes");
                break;
            }
            default:
                System.err.println("unknown cmd " + cmd);
                System.exit(2);
        }
    }
}
