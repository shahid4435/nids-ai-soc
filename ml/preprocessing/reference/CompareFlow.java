import cic.cs.unb.ca.jnetpcap.BasicFlow;
import cic.cs.unb.ca.jnetpcap.BasicPacketInfo;
import cic.cs.unb.ca.jnetpcap.IdGenerator;
import java.nio.file.Files;
import java.nio.file.Paths;

/** Feed packet metadata into the unmodified upstream feature core. */
public class CompareFlow {
    public static void main(String[] args) throws Exception {
        IdGenerator ids = new IdGenerator();
        BasicFlow flow = null;
        byte[] client = {(byte)192, 0, 2, 1};
        byte[] server = {(byte)192, 0, 2, 2};
        for (String line : Files.readAllLines(Paths.get(args[0]))) {
            String[] v = line.split("\t");
            boolean forward = v[0].equals("F");
            BasicPacketInfo p = new BasicPacketInfo(forward ? client : server,
                forward ? server : client, forward ? 40000 : 21, forward ? 21 : 40000,
                6, Long.parseLong(v[1]), ids);
            p.setPayloadBytes(Long.parseLong(v[2]));
            p.setHeaderBytes(Long.parseLong(v[3]));
            int flags = Integer.parseInt(v[4]);
            p.setFlagFIN((flags & 1) != 0); p.setFlagSYN((flags & 2) != 0);
            p.setFlagRST((flags & 4) != 0); p.setFlagPSH((flags & 8) != 0);
            p.setFlagACK((flags & 16) != 0); p.setFlagURG((flags & 32) != 0);
            p.setFlagECE((flags & 64) != 0); p.setFlagCWR((flags & 128) != 0);
            p.setTCPWindow(Integer.parseInt(v[5]));
            if (flow == null) flow = new BasicFlow(true, p, 5000000L);
            else flow.addPacket(p);
        }
        if (flow == null) throw new IllegalArgumentException("Empty fixture");
        emit("Flow Duration", flow.getFlowDuration());
        emit("Total Fwd Packets", flow.getTotalFwdPackets());
        emit("Total Backward Packets", flow.getTotalBackwardPackets());
        emit("Total Length of Fwd Packets", flow.getTotalLengthofFwdPackets());
        emit("Total Length of Bwd Packets", flow.getTotalLengthofBwdPackets());
        emit("Fwd Packet Length Std", flow.getFwdPacketLengthStd());
        emit("Fwd Header Length", flow.getFwdHeaderLength());
        emit("Flow Bytes/s", flow.getFlowBytesPerSec());
        emit("Flow Packets/s", flow.getFlowPacketsPerSec());
        emit("CWE Flag Count", flow.getFlagCount("CWR"));
        emit("URG Flag Count", flow.getFlagCount("URG"));
        emit("Subflow Fwd Packets", flow.getSflow_fpackets());
        emit("Idle Max", flow.getIdleMax());
    }
    private static void emit(String name, double value) {
        System.out.println(name + "\t" + value);
    }
}
