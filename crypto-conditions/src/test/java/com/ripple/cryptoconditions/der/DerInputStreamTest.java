package com.ripple.cryptoconditions.der;

/*-
 * ========================LICENSE_START=================================
 * Crypto Conditions
 * %%
 * Copyright (C) 2016 - 2018 Ripple Labs
 * %%
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 * =========================LICENSE_END==================================
 */

import static org.hamcrest.CoreMatchers.is;
import static org.junit.Assert.assertThat;
import static org.junit.Assert.fail;

import com.google.common.io.BaseEncoding;
import com.ripple.cryptoconditions.Condition;
import com.ripple.cryptoconditions.CryptoConditionReader;
import com.ripple.cryptoconditions.Fulfillment;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Unit tests for {@link DerInputStream}.
 */
public class DerInputStreamTest {

  private static final String FINGERPRINT =
      "66687AADF862BD776C8FC18B8E9F8E20089714856EE233B3902A591D0D5F2925";
  private static final String CANONICAL_CONDITION = "A0258020" + FINGERPRINT + "810120";

  @Test
  public void readShortFormLength() throws Exception {
    assertLength("00", 0, 1);
    assertLength("25", 37, 1);
    assertLength("7F", 127, 1);
  }

  @Test
  public void readLongFormLength() throws Exception {
    assertLength("8180", 128, 2);
    assertLength("82FFFF", 65535, 3);
    assertLength("847FFFFFFF", Integer.MAX_VALUE, 5);
  }

  @Test
  public void readLengthPaddedWithLeadingZeros() throws Exception {
    assertLength("8125", 37, 2);
    assertLength("8400000025", 37, 5);
    assertLength("850000000025", 37, 6);
    assertLength("86000000000025", 37, 7);
    assertLength("8700000000000025", 37, 8);
    assertLength("880000000000000025", 37, 9);
    assertLength("88000000007FFFFFFF", Integer.MAX_VALUE, 9);
  }

  @Test
  public void readLengthWithTooManyLengthBytes() throws Exception {
    assertLengthFails("89000000000000000025", "DER length more than 8 bytes: 9");
    assertLengthFails("FF", "DER length more than 8 bytes: 127");
  }

  @Test
  public void readLengthThatIsTooLarge() throws Exception {
    assertLengthFails("8480000000", "DER length too large: 2147483648");
    // These would be 37 if the length were truncated to an int.
    assertLengthFails("850100000025", "DER length too large: 4294967333");
    assertLengthFails("880100000000000025", "DER length too large: 72057594037927973");
    assertLengthFails("88FFFFFFFFFFFFFFFF", "DER length too large: 18446744073709551615");
  }

  @Test
  public void readLengthThatIsTruncated() throws Exception {
    assertLengthFails("8800000000000000", "End of stream found reading length.");
  }

  /**
   * This condition is from the validated XRPL Testnet transaction
   * 6CAB841B03E6095D334BDD32C112478E6B31B8A3607462F6070EFFBF754C7063.
   */
  @Test
  public void readConditionWithFiveByteLength() throws Exception {
    assertThat(readCondition("A08500000000258020" + FINGERPRINT + "810120"),
        is(readCondition(CANONICAL_CONDITION)));
  }

  @Test
  public void readConditionWithPaddedInnerLengths() throws Exception {
    assertThat(
        readCondition("A035" + "80880000000000000020" + FINGERPRINT + "81880000000000000001" + "20"),
        is(readCondition(CANONICAL_CONDITION)));
  }

  @Test
  public void readFulfillmentWithPaddedLengths() throws Exception {
    final Fulfillment expected = CryptoConditionReader.readFulfillment(decode("A0038001AA"));

    assertThat(CryptoConditionReader.readFulfillment(
        decode("A0880000000000000008" + "80850000000001" + "AA")), is(expected));
  }

  private static void assertLength(String hex, int expectedLength, int expectedBytesRead)
      throws IOException, DerEncodingException {
    final AtomicInteger bytesRead = new AtomicInteger();

    assertThat(readLength(hex, bytesRead), is(expectedLength));
    assertThat(bytesRead.get(), is(expectedBytesRead));
  }

  private static void assertLengthFails(String hex, String expectedMessage) throws IOException {
    try {
      readLength(hex, new AtomicInteger());
      fail("Expected a DerEncodingException for " + hex);
    } catch (DerEncodingException e) {
      assertThat(e.getMessage(), is(expectedMessage));
    }
  }

  private static int readLength(String hex, AtomicInteger bytesRead)
      throws IOException, DerEncodingException {
    try (DerInputStream in = new DerInputStream(new ByteArrayInputStream(decode(hex)))) {
      return in.readLength(bytesRead);
    }
  }

  private static Condition readCondition(String hex) throws DerEncodingException {
    return CryptoConditionReader.readCondition(decode(hex));
  }

  private static byte[] decode(String hex) {
    return BaseEncoding.base16().decode(hex);
  }
}
