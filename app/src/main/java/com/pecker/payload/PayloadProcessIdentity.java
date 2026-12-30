package com.pecker.payload;
final class PayloadProcessIdentity {
    static boolean usable(String name) {
        return name != null && !name.isEmpty() && !name.startsWith("zygote") && !name.startsWith("usap");
    }
    private PayloadProcessIdentity() {}
}
