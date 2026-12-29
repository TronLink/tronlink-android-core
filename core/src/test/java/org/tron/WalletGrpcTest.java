package org.tron;

import com.google.api.AnnotationsProto;

import org.junit.Test;
import org.tron.api.GrpcAPI;
import org.tron.api.WalletGrpc;
import org.tron.protos.Protocol;

import java.io.ByteArrayInputStream;

import static org.junit.Assert.assertEquals;

public class WalletGrpcTest {
    @Test
    public void getAccountResolvesHttpOption() {
        String post = GrpcAPI.getDescriptor().findServiceByName("Wallet")
                .findMethodByName("GetAccount").getOptions()
                .getExtension(AnnotationsProto.http).getPost();
        assertEquals("/wallet/getaccount", post);
    }

    @Test
    public void getAccountParsesSerializedRequest() {
        Protocol.Account account = Protocol.Account.newBuilder().setBalance(123).build();
        assertEquals(account, WalletGrpc.getGetAccountMethod().parseRequest(
                new ByteArrayInputStream(account.toByteArray())));
    }
}
