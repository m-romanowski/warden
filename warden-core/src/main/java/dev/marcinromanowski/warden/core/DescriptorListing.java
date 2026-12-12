package dev.marcinromanowski.warden.core;

import java.util.List;

record DescriptorListing(int result, List<ListedDescriptor> descriptors) {

  DescriptorListing {
    descriptors = List.copyOf(descriptors);
  }
}
