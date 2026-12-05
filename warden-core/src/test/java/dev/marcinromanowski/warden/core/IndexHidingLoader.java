package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.io.InputStream;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLStreamHandler;

final class IndexHidingLoader extends ClassLoader {

  private final String hidden;
  private final boolean missing;

  IndexHidingLoader(String hidden, boolean missing) {
    super(ProxyClassPreload.class.getClassLoader());
    this.hidden = hidden;
    this.missing = missing;
  }

  @Override
  public URL getResource(String name) {
    if (!name.equals(hidden)) {
      return super.getResource(name);
    }
    if (missing) {
      return null;
    }
    try {
      return URL.of(URI.create("unreadable:/" + name), new URLStreamHandler() {
        @Override
        protected URLConnection openConnection(URL url) {
          return new URLConnection(url) {
            @Override
            public void connect() throws IOException {
              throw new IOException("the index cannot be read");
            }

            @Override
            public InputStream getInputStream() throws IOException {
              throw new IOException("the index cannot be read");
            }
          };
        }
      });
    } catch (MalformedURLException unexpected) {
      throw new IllegalStateException(unexpected);
    }
  }
}
