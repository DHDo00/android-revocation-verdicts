import com.android.tradefed.util.GenericLogcatEventParser;
import com.android.tradefed.util.FixedByteArrayOutputStream;
import java.nio.file.*;
import java.util.*;
import java.io.*;
import java.nio.charset.StandardCharsets;

public class Replay {
  private static void check(boolean ok, String error) {
    if (!ok) throw new IllegalStateException(error);
  }
  public static void main(String[] args) throws Exception {
    Path root=Paths.get(args[0]), out=Paths.get(args[1]);
    Files.createDirectories(out);
    for (String platform:List.of("phone","p11","virtual")) for (int s=1;s<=3;s++){
      Path input=root.resolve("paired/evidence/"+platform+"/logcat"+s+".txt");
      byte[] original=Files.readAllBytes(input);
      FixedByteArrayOutputStream sink=new FixedByteArrayOutputStream(4*1024*1024);
      sink.write(original);
      byte[] result=sink.getData().readAllBytes();
      check(Arrays.equals(original,result),"Collector size limit reached");
      List<String> lines=Files.readAllLines(input);
      for(int chunk: List.of(2688, 500, 1)){
        List<String> received=new ArrayList<>();
        try (var parser=new GenericLogcatEventParser<String>(null)) {
          for(String key:List.of("S","E","A","B")) parser.registerEventTrigger("SEC27Probe","|"+key+"|",key);
          for(int i=1;i<lines.size();i+=chunk) {
            int stop=Math.min(i+chunk,lines.size());
            parser.parseEvents(lines.subList(i,stop).toArray(String[]::new));
            for(var e=parser.pollForEvent();e!=null;e=parser.pollForEvent()){
              String msg=e.getMessage().strip();
              check(msg.contains("|"+e.getEventType()+"|"),"Mismatched trigger");
              received.add(msg);
            }
          }
        }
        Path file=out.resolve(platform+"-"+s+"-"+chunk+".txt");
        Files.write(file,received,StandardCharsets.UTF_8);
        System.out.println(file.getFileName()+" records "+received.size()+" input "+(lines.size()-1));
      }
    }
  }
}
