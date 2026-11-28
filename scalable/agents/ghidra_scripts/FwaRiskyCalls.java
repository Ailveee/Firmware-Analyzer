// Lists references to risky imported functions. Read-only: it changes nothing in the program.
// @category FirmwareAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

public class FwaRiskyCalls extends GhidraScript {
    private static final Map<String, String> RISKY = new HashMap<>();
    private static final Set<String> NETWORK = new HashSet<>(Arrays.asList(
        "socket", "bind", "listen", "accept", "accept4", "recv", "recvfrom", "recvmsg"));
    static {
        for (String n : new String[] {"strcpy", "strcat", "sprintf", "vsprintf", "gets", "stpcpy"}) RISKY.put(n, "unbounded_copy");
        for (String n : new String[] {"system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve"}) RISKY.put(n, "command_exec");
    }

    private static String base(String n) {
        int i = n.indexOf('@');
        return i > 0 ? n.substring(0, i) : n;
    }

    private static String q(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    private void scan(Function f, FunctionManager fm, Map<String, List<String[]>> sites, Set<String> seen) {
        Function target = (f.isThunk() && f.getThunkedFunction(true) != null) ? f.getThunkedFunction(true) : f;
        String name = base(target.getName());
        if (!RISKY.containsKey(name)) return;
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        while (it.hasNext()) {
            Reference ref = it.next();
            Function caller = fm.getFunctionContaining(ref.getFromAddress());
            if (caller == null || caller.isThunk() || caller.equals(f)) continue;
            if (!seen.add(name + "@" + ref.getFromAddress())) continue;
            sites.computeIfAbsent(name, k -> new ArrayList<>())
                 .add(new String[] {base(caller.getName()), ref.getFromAddress().toString()});
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) { printerr("usage: FwaRiskyCalls.java <output-dir>"); return; }
        FunctionManager fm = currentProgram.getFunctionManager();

        Set<String> network = new TreeSet<>();
        for (Function f : fm.getExternalFunctions()) {
            String n = base(f.getName());
            if (NETWORK.contains(n)) network.add(n);
        }

        Map<String, List<String[]>> sites = new TreeMap<>();
        Set<String> seen = new HashSet<>();
        for (Function f : fm.getFunctions(true)) scan(f, fm, sites, seen);
        for (Function f : fm.getExternalFunctions()) scan(f, fm, sites, seen);

        StringBuilder sb = new StringBuilder();
        sb.append("{\"program\":").append(q(currentProgram.getName()))
          .append(",\"language\":").append(q(currentProgram.getLanguageID().toString()))
          .append(",\"functions\":").append(fm.getFunctionCount())
          .append(",\"network_imports\":[");
        boolean first = true;
        for (String n : network) { if (!first) sb.append(','); first = false; sb.append(q(n)); }
        sb.append("],\"risky\":[");
        first = true;
        for (Map.Entry<String, List<String[]>> e : sites.entrySet()) {
            if (!first) sb.append(',');
            first = false;
            List<String[]> list = e.getValue();
            sb.append("{\"callee\":").append(q(e.getKey()))
              .append(",\"category\":").append(q(RISKY.get(e.getKey())))
              .append(",\"count\":").append(list.size()).append(",\"sites\":[");
            for (int i = 0; i < Math.min(list.size(), 40); i++) {
                if (i > 0) sb.append(',');
                sb.append("{\"caller\":").append(q(list.get(i)[0])).append(",\"address\":").append(q(list.get(i)[1])).append('}');
            }
            sb.append("]}");
        }
        sb.append("]}");
        Files.write(Paths.get(args[0], currentProgram.getName() + ".json"), sb.toString().getBytes(StandardCharsets.UTF_8));
    }
}
