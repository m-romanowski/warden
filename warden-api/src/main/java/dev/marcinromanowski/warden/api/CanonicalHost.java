package dev.marcinromanowski.warden.api;

import com.ibm.icu.text.IDNA;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * A host in the one spelling warden decides, carries and connects on. A name is lower case, in the
 * ASCII form UTS 46 non-transitional processing gives it, with no trailing root dot, and every label
 * is letters, digits, hyphens and underscores. A spelling with characters outside ASCII is mapped
 * first and then read as its mapped form, so a name of fullwidth digits is read as the address it
 * spells. An address literal is in the form
 * {@link InetAddress#getHostAddress()} gives it. A request's host is read into this once, and
 * everything after the read takes it, so no later step can read the same spelling another way.
 */
public final class CanonicalHost {

  private static final String ROOT_LABEL = ".";
  private static final String INVALID = "invalid";
  private static final String UNDER_INVALID = ".invalid";
  private static final int MAXIMUM_NAME_LENGTH = 253;
  private static final Pattern NAME_LABEL = Pattern.compile("[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?");
  private static final Pattern NUMERIC_LABEL = Pattern.compile("[0-9]+|0x[0-9a-f]*");
  private static final Pattern ADDRESS_SYNTAX = Pattern.compile("[\\[\\]:%]");
  private static final IDNA UTS46 =
      IDNA.getUTS46Instance(IDNA.NONTRANSITIONAL_TO_ASCII | IDNA.CHECK_BIDI | IDNA.CHECK_CONTEXTJ);
  private static final Set<IDNA.Error> HOST_NAME_SPELLINGS = EnumSet.of(IDNA.Error.HYPHEN_3_4);

  private final String text;
  private final boolean ipv6;
  private final boolean addressLiteral;

  private CanonicalHost(String text, boolean ipv6, boolean addressLiteral) {
    this.text = text;
    this.ipv6 = ipv6;
    this.addressLiteral = addressLiteral;
  }

  /**
   * Reads a host spelling. One trailing dot, the root label, is accepted and dropped from a name.
   *
   * @param spelling the host as a client or a rule spells it
   * @return the host it names
   * @throws IllegalArgumentException if the spelling is blank, has an empty label other than the
   *     root's, names a zone id, puts brackets around anything but an IPv6 literal, has a label no
   *     host name carries, or is all numbers in a form a resolver could read as an address another way
   */
  public static CanonicalHost of(String spelling) {
    String host = Preconditions.nonBlank(spelling, "host");
    if (isAscii(host)) {
      return ofAscii(spelling, host.toLowerCase(Locale.ROOT));
    }
    String mapped = uts46(spelling, host);
    if (ADDRESS_SYNTAX.matcher(mapped)
        .find()) {
      throw refused(spelling, "its mapped form is no host name and no address in a form a client sends");
    }
    return ofAscii(spelling, mapped);
  }

  private static CanonicalHost ofAscii(String spelling, String host) {
    if (host.indexOf('%') >= 0) {
      throw refused(spelling, "it names a zone id, which no proxy target needs");
    }
    if (host.startsWith("[")) {
      return bracketedLiteral(spelling, host);
    }
    if (host.indexOf('[') >= 0 || host.indexOf(']') >= 0) {
      throw refused(spelling, "a bracket belongs only around an IPv6 literal");
    }
    if (host.indexOf(':') >= 0) {
      return addressLiteral(spelling, host);
    }
    boolean rooted = host.endsWith(ROOT_LABEL);
    String name = rooted ? host.substring(0, host.length() - 1) : host;
    requireNoEmptyLabel(spelling, name);
    if (Arrays.stream(name.split("\\.", -1))
        .allMatch(label -> NUMERIC_LABEL.matcher(label)
            .matches())) {
      return numericLiteral(spelling, name, rooted);
    }
    return new CanonicalHost(asciiName(spelling, name), false, false);
  }

  static String nameSuffix(String spelling) {
    String required = Preconditions.nonBlank(spelling, "suffix");
    String suffix = isAscii(required) ? required.toLowerCase(Locale.ROOT) : uts46(spelling, required);
    String name = suffix.endsWith(ROOT_LABEL) ? suffix.substring(0, suffix.length() - 1) : suffix;
    requireNoEmptyLabel(spelling, name);
    return asciiName(spelling, name);
  }

  private static void requireNoEmptyLabel(String spelling, String name) {
    if (name.isEmpty() || name.startsWith(ROOT_LABEL) || name.endsWith(ROOT_LABEL) || name.contains("..")) {
      throw refused(spelling, "it has an empty label, which no resolver reads as a host");
    }
  }

  private static CanonicalHost numericLiteral(String spelling, String name, boolean rooted) {
    boolean ambiguous = Arrays.stream(name.split("\\."))
        .anyMatch(label -> label.startsWith("0x") || label.length() > 1 && label.startsWith("0"));
    if (rooted || ambiguous) {
      throw refused(spelling, "it is all numbers in a form a resolver reads as an address warden does not");
    }
    try {
      InetAddress address = InetAddress.ofLiteral(name);
      return new CanonicalHost(address.getHostAddress(), address instanceof Inet6Address, true);
    } catch (IllegalArgumentException notAnAddress) {
      throw refused(spelling, "it is all numbers but no address, which a resolver may still read as one");
    }
  }

  private static String asciiName(String spelling, String name) {
    String ascii = uts46(spelling, name);
    if (ascii.length() > MAXIMUM_NAME_LENGTH || !Arrays.stream(ascii.split("\\.", -1))
        .allMatch(label -> NAME_LABEL.matcher(label)
            .matches())) {
      throw refused(spelling, "a label has a character no host name carries");
    }
    return ascii;
  }

  private static String uts46(String spelling, String name) {
    StringBuilder ascii = new StringBuilder();
    IDNA.Info info = new IDNA.Info();
    UTS46.nameToASCII(name, ascii, info);
    Set<IDNA.Error> errors = EnumSet.noneOf(IDNA.Error.class);
    errors.addAll(info.getErrors());
    errors.removeAll(HOST_NAME_SPELLINGS);
    if (!errors.isEmpty()) {
      throw refused(spelling, "it is no internationalised name UTS 46 reads: " + errors);
    }
    return ascii.toString();
  }

  private static boolean isAscii(String spelling) {
    return spelling.chars()
        .allMatch(character -> character < 0x80);
  }

  private static CanonicalHost bracketedLiteral(String spelling, String host) {
    if (!host.endsWith("]") || host.indexOf(':') < 0) {
      throw refused(spelling, "brackets belong only around an IPv6 literal");
    }
    return addressLiteral(spelling, host.substring(1, host.length() - 1));
  }

  private static CanonicalHost addressLiteral(String spelling, String literal) {
    try {
      InetAddress address = InetAddress.ofLiteral(literal);
      return new CanonicalHost(address.getHostAddress(), address instanceof Inet6Address, true);
    } catch (IllegalArgumentException notAnAddress) {
      throw refused(spelling, "it is not an IPv6 literal");
    }
  }

  private static IllegalArgumentException refused(String spelling, String reason) {
    return new IllegalArgumentException("host " + spelling + " names no host warden can read: " + reason);
  }

  /**
   * The canonical spelling, an IPv6 literal without brackets.
   *
   * @return the canonical spelling
   */
  public String text() {
    return text;
  }

  /**
   * The spelling a URI or an authority carries, an IPv6 literal in brackets.
   *
   * @return the spelling for a URI
   */
  public String uriHost() {
    return ipv6 ? "[" + text + "]" : text;
  }

  /**
   * Whether this host is the reserved name {@code invalid} or a name under it, which RFC 6761
   * section 6.4 keeps out of every resolver. It reads the canonical spelling, so every spelling of
   * one name answers alike, and it is false for every address literal.
   *
   * @return true for {@code invalid} and every name under it
   */
  public boolean inInvalidDomain() {
    return !addressLiteral && namesInvalidDomain(text);
  }

  static boolean namesInvalidDomain(String asciiName) {
    return INVALID.equals(asciiName) || asciiName.endsWith(UNDER_INVALID);
  }

  /**
   * Whether this host is an address literal rather than a name.
   *
   * @return true for an address literal
   */
  public boolean isAddressLiteral() {
    return addressLiteral;
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof CanonicalHost host && text.equals(host.text);
  }

  @Override
  public int hashCode() {
    return text.hashCode();
  }

  @Override
  public String toString() {
    return text;
  }
}
