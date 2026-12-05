package dev.marcinromanowski.warden.core;

import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.List;

final class SystemInterfaceAddresses implements InterfaceAddresses {

  @Override
  public List<OwnInterfaceAddress> listed() {
    List<OwnInterfaceAddress> listed = new ArrayList<>();
    try {
      for (NetworkInterface network : NetworkInterface.networkInterfaces()
          .toList()) {
        for (InterfaceAddress address : network.getInterfaceAddresses()) {
          listed.add(new OwnInterfaceAddress(network.getName(), address.getAddress(), address.getNetworkPrefixLength()));
        }
      }
    } catch (SocketException | RuntimeException unreadable) {
      throw new AddressCheckFailure("interface-enumeration-failed", "this machine's interfaces could not be listed: " + unreadable,
          unreadable);
    }
    return List.copyOf(listed);
  }
}
