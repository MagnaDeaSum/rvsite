// App.java -- Java sample source, compiled by javac into a real .class (also packaged into a JAR)
import java.util.*;

class App {
    static final String TAG = "rvsite-java-sample";
    static long fold(int[] v) {
        long s = 0;
        for (int x : v) s += x * 3L;
        return s;
    }
    public static void main(String[] args) {
        int[] v = {3, 1, 4, 1, 5};
        System.out.println(TAG + " args=" + args.length + " fold=" + fold(v));
    }
}
