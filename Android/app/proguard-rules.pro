# JNI_OnLoad looks up the callback by its JVM descriptor.
-keep class org.approute.android.RustTunnel {
    native <methods>;
    public static int ownerPolicy(int, byte[], int, byte[], int);
}
