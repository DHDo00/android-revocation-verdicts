import com.android.compatibility.common.util.LogcatInspector;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;

// Replay only logcat's stdout; upstream code does the substring search and assertion.
public class InspectorReplay extends LogcatInspector {
  final byte[] data;
  final String groupStart;
  InspectorReplay(List<String> snapshot, String start) {
    data=(String.join("\n",snapshot)+"\n").getBytes(StandardCharsets.UTF_8);
    groupStart=start;
  }
  @Override protected InputStream executeShellCommand(String cmd) {
    if(!cmd.equals("logcat -v epoch -v usec -d SEC27Probe:I *:S")) throw new IllegalArgumentException(cmd);
    return new ByteArrayInputStream(data);
  }
  boolean contains(String label) throws IOException {
    try {
      assertLogcatContainsInOrder("SEC27Probe:I *:S",1,groupStart,"|"+label+"|-");
      return true;
    } catch(AssertionError e) {
      if(!e.getMessage().contains("Couldn't find |"+label+"|-")) throw e;
      return false;
    }
  }
  public static void main(String[] args) throws Exception {
    Path dir=Path.of(args[0]);
    var jobs=new ArrayList<Callable<String>>();
    for(String line:Files.readAllLines(dir.resolve("inspector-input.tsv"))) {
      String[] parts=line.split("\t");
      var checker = new InspectorReplay(Arrays.asList(parts).subList(4,parts.length),parts[3]);
      jobs.add(()->String.join(",",parts[0],parts[1],parts[2],Boolean.toString(checker.contains("D")),Boolean.toString(checker.contains("R"))));
    }
    var pool=Executors.newFixedThreadPool(16);
    try {
      var output=new ArrayList<String>();
      output.add("platform,session,group,observed_D,observed_R");
      for(var f:pool.invokeAll(jobs))output.add(f.get());
      Files.write(dir.resolve("inspector.csv"),output);
      System.out.println("LogcatInspector groups: "+jobs.size());
    } finally { pool.shutdownNow(); }
  }
}
