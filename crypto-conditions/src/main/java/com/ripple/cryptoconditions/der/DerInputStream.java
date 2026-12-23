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

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * An input stream for reading DER encoded data.
 */
public class DerInputStream extends FilterInputStream {

  /**
   * The maximum number of bytes that may be used to encode a length. This matches the limit that xrpld applies on
   * 64-bit platforms.
   */
  private static final int MAX_LENGTH_OF_LENGTH = 8;

  public DerInputStream(InputStream in) {
    super(in);
  }

  /**
   * Reads a tagged, constructed DER object from the stream.
   *
   * @param expectedTagNumber The tag number expected to be read.
   * @param limit             The maximum allowable object length.
   * @param bytesRead         Will be updated with the number from bytes read from the stream.
   *
   * @return A DER object read from the stream.
   *
   * @throws DerEncodingException if any of the DER-encoded bytes are incorrectly encoded.
   * @throws IOException          if any kind of problem occurs while reading bytes.
   */
  public DerObject readTaggedConstructedObject(
      int expectedTagNumber, int limit, AtomicInteger bytesRead
  ) throws IOException, DerEncodingException {

    DerObject object = readObject(limit, bytesRead);
    int expectedTag = DerTag.TAGGED.getTag() + DerTag.CONSTRUCTED.getTag() + expectedTagNumber;
    if (object.getTag() != expectedTag) {
      throw new DerEncodingException(
          "Expected tag: " + expectedTag + " but got: " + object.getTag());
    }

    return object;
  }

  /**
   * Reads a tagged DER object from the stream.
   *
   * @param expectedTagNumber The tag number expected to be read.
   * @param limit             The maximum allowable object length.
   * @param bytesRead         Will be updated with the number from bytes read from the stream.
   *
   * @return A DER object read from the stream.
   *
   * @throws DerEncodingException if any of the DER-encoded bytes are incorrectly encoded.
   * @throws IOException          if any kind of problem occurs while reading bytes.
   */
  public DerObject readTaggedObject(int expectedTagNumber, int limit, AtomicInteger bytesRead)
      throws IOException, DerEncodingException {

    DerObject object = readObject(limit, bytesRead);
    if (object.getTag() != (DerTag.TAGGED.getTag() + expectedTagNumber)) {
      throw new DerEncodingException(
          "Expected tag: " + Integer.toHexString(DerTag.TAGGED.getTag() + expectedTagNumber)
              + " but got: " + Integer.toHexString(object.getTag()));
    }
    return object;

  }

  /**
   * Reads a DER object from the stream.
   *
   * @param limit     The maximum allowable object length.
   * @param bytesRead Will be updated with the number from bytes read from the stream.
   *
   * @return A DER object read from the stream.
   *
   * @throws DerEncodingException if any of the DER-encoded bytes are incorrectly encoded.
   * @throws IOException          if any kind of problem occurs while reading bytes.
   */
  public DerObject readObject(int limit, AtomicInteger bytesRead)
      throws IOException, DerEncodingException {

    AtomicInteger innerBytesRead = new AtomicInteger(0);
    DerObject obj = new DerObject();
    obj.setTag(readTag(innerBytesRead));
    obj.setLength(readLength(innerBytesRead));
    if ((long) innerBytesRead.get() + obj.getLength() > limit) {
      throw new DerEncodingException(
          "Object length [" + obj.getLength() + "] is larger than allowed.");
    }
    bytesRead.addAndGet(innerBytesRead.get());

    if (obj.getLength() > 0) {
      obj.setValue(readValue(obj.getLength(), bytesRead));
    } else {
      obj.setValue(new byte[]{});
    }
    return obj;
  }

  /**
   * Reads a DER tag from the stream.
   *
   * @param expectedTag The expected tag.
   * @param bytesRead   Will be updated with the number from bytes read from the stream.
   * @param flags       A set from expected DER tags.
   *
   * @return The tag read from the stream.
   *
   * @throws DerEncodingException if any of the DER-encoded bytes are incorrectly encoded.
   * @throws IOException          if any kind of problem occurs while reading bytes.
   */
  public int readTag(int expectedTag, AtomicInteger bytesRead, DerTag... flags)
      throws DerEncodingException, IOException {
    int tag = readTag(bytesRead, flags);

    if (tag != expectedTag) {
      throw new DerEncodingException("Expected tag: " + Integer.toHexString(expectedTag) + ", got: "
          + Integer.toHexString(tag));
    }
    return tag;
  }

  /**
   * Reads a DER tag from the stream.
   *
   * @param bytesRead     Will be updated with the number of bytes read from the stream.
   * @param expectedFlags A set from DER tags that are expected.
   *
   * @return A DER tag read from the stream.
   *
   * @throws DerEncodingException if any of the DER-encoded bytes are incorrectly encoded.
   * @throws IOException          if any kind of problem occurs while reading bytes.
   */
  public int readTag(AtomicInteger bytesRead, DerTag... expectedFlags)
      throws DerEncodingException, IOException {

    int tag = in.read();
    bytesRead.incrementAndGet();

    if (tag < 0) {
      throw new DerEncodingException("Expected tag, got end of stream.");
    }

    for (DerTag expected : expectedFlags) {
      tag -= expected.getTag();
    }

    if (tag < 0) {
      throw new DerEncodingException("Some flags are missing resulting in a tag value of < 0.");
    }

    return tag;
  }

  /**
   * Reads a length indicator from the DER encoded stream.
   *
   * <p>DER requires a length to be encoded in as few bytes as possible, but this method also accepts lengths that are
   * padded with leading zeros, up to a total of 8 bytes. The XRP Ledger accepts such encodings, so they can be present
   * in validated transactions.</p>
   *
   * @param bytesRead Will be updated with the number of bytes read.
   *
   * @return The value from the length indicator.
   *
   * @throws DerEncodingException if any of the DER-encoded bytes are incorrectly encoded.
   * @throws IOException          if any kind of problem occurs while reading bytes.
   */
  public int readLength(AtomicInteger bytesRead) throws DerEncodingException, IOException {

    int lengthOfLength = 1;
    int length = in.read();
    bytesRead.incrementAndGet();

    if (length > 127) {
      lengthOfLength = length & 0x7f;
      if (lengthOfLength > MAX_LENGTH_OF_LENGTH) {
        throw new DerEncodingException(
            "DER length more than " + MAX_LENGTH_OF_LENGTH + " bytes: " + lengthOfLength);
      }
      long longLength = 0;
      for (int i = 0; i < lengthOfLength; i++) {
        int next = in.read();
        bytesRead.incrementAndGet();
        if (next < 0) {
          throw new DerEncodingException("End of stream found reading length.");
        }

        longLength = (longLength << 8) + next;
      }
      // An 8-byte length with its high bit set overflows to a negative number.
      if (longLength < 0 || longLength > Integer.MAX_VALUE) {
        throw new DerEncodingException(
            "DER length too large: " + Long.toUnsignedString(longLength));
      }
      length = (int) longLength;
    }

    return length;
  }


  /**
   * Reads a raw value from the DER encoded stream.
   *
   * @param length    The number of bytes to read.
   * @param bytesRead Will be updated with the number from bytes read.
   *
   * @return The raw value read from the stream.
   *
   * @throws DerEncodingException if any of the DER-encoded bytes are incorrectly encoded.
   * @throws IOException          if any kind of problem occurs while reading bytes.
   */
  public byte[] readValue(int length, AtomicInteger bytesRead)
      throws IOException, DerEncodingException {

    byte[] buffer = new byte[length];
    if (in.read(buffer, 0, length) < length) {
      throw new DerEncodingException("End of stream found reading value.");
    }
    bytesRead.addAndGet(length);

    return buffer;
  }
}
