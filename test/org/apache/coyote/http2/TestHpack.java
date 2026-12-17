/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.http.MimeHeaders;

public class TestHpack {

    @Test
    public void testEncode() throws Exception {
        MimeHeaders headers = new MimeHeaders();
        headers.setValue("header1").setString("value1");
        headers.setValue(":status").setString("200");
        headers.setValue("header2").setString("value2");
        ByteBuffer output = ByteBuffer.allocate(512);
        HpackEncoder encoder = new HpackEncoder();
        encoder.encode(headers, output);
        output.flip();
        // Size is supposed to be 33 without huffman, or 27 with it
        // TODO: use the HpackHeaderFunction to enable huffman predictably
        Assert.assertEquals(27, output.remaining());
        output.clear();
        encoder.encode(headers, output);
        output.flip();
        // Size is now 3 after using the table
        Assert.assertEquals(3, output.remaining());
    }

    @Test
    public void testDecode() throws Exception {
        MimeHeaders headers = new MimeHeaders();
        headers.setValue("header1").setString("value1");
        headers.setValue(":status").setString("200");
        headers.setValue("header2").setString("value2");
        ByteBuffer output = ByteBuffer.allocate(512);
        HpackEncoder encoder = new HpackEncoder();
        encoder.encode(headers, output);
        output.flip();
        MimeHeaders headers2 = new MimeHeaders();
        HpackDecoder decoder = new HpackDecoder();
        decoder.setHeaderEmitter(new HeadersListener(headers2));
        decoder.decode(output);
        // Redo (table is supposed to be updated)
        output.clear();
        encoder.encode(headers, output);
        output.flip();
        headers2.recycle();
        Assert.assertEquals(3, output.remaining());
        // Check that the decoder is using the table right
        decoder.decode(output);
        Assert.assertEquals("value2", headers2.getHeader("header2"));
    }

    private static class HeadersListener implements HpackDecoder.HeaderEmitter {
        private final MimeHeaders headers;
        public HeadersListener(MimeHeaders headers) {
            this.headers = headers;
        }
        @Override
        public void emitHeader(String name, String value) {
            headers.setValue(name).setString(value);
        }
        @Override
        public void setHeaderException(StreamException streamException) {
            // NO-OP
        }
        @Override
        public void validateHeaders() throws StreamException {
            // NO-OP
        }
    }

    @Test
    public void testHeaderValueBug60451() throws HpackException {
        doTestHeaderValueBug60451("fooébar");
    }

    @Test
    public void testHeaderValueFullRange() {
        for (int i = 0; i < 256; i++) {
            // Skip the control characters except VTAB
            if (i == 9 || i > 31 && i < 127 || i > 127) {
                try {
                    doTestHeaderValueBug60451("foo" + Character.toString((char) i)  + "bar");
                } catch (Exception e) {
                    e.printStackTrace();
                    Assert.fail(e.getMessage() + "[" + i + "]");
                }
            }
        }
    }

    @Test
    public void testHeaderValueLiteralFullRange() throws Exception {
        for (int i = 0; i < 256; i++) {
            // Literal Header Field without Indexing - New Name. Neither the
            // name nor the value is Huffman encoded.
            ByteBuffer input = ByteBuffer.wrap(new byte[] { 0x00, 0x01, 'x', 0x01, (byte) i });
            MimeHeaders headers = new MimeHeaders();
            HpackDecoder decoder = new HpackDecoder();
            decoder.setHeaderEmitter(new HeadersListener(headers));
            decoder.decode(input);
            Assert.assertEquals("Character [" + i + "]", Character.toString((char) i),
                    headers.getHeader("x"));
        }
    }

    @Test(expected=HpackException.class)
    public void testExcessiveStringLiteralPadding() throws Exception {
        MimeHeaders headers = new MimeHeaders();
        headers.setValue("X-test").setString("foobar");
        ByteBuffer output = ByteBuffer.allocate(512);
        HpackEncoder encoder = new HpackEncoder();
        encoder.encode(headers, output);
        // Hack the output buffer to extend the EOS marker for the header value
        // by another byte
        output.array()[7] = (byte) -122;
        output.put((byte) -1);
        output.flip();
        MimeHeaders headers2 = new MimeHeaders();
        HpackDecoder decoder = new HpackDecoder();
        decoder.setHeaderEmitter(new HeadersListener(headers2));
        decoder.decode(output);
    }


    /*
     * Header names and values must be decoded without using any state that is
     * shared between invocations (CVE-2020-17527). If any such state is used, a
     * header value from one header block can leak into the header value
     * decoded from another header block.
     */
    @Test
    public void testDecodeStringsConcurrently() throws Exception {
        final int threadCount = 8;
        final int iterations = 1000;
        final int headersPerBlock = 20;
        final int valueLength = 100;

        // Each thread decodes its own header block which uses names and values
        // that are unique to that thread. Use literal header fields without
        // indexing so the dynamic table is not used. Alternate between plain
        // and Huffman encoded values so both code paths are used.
        final byte[][] blocks = new byte[threadCount][];
        for (int t = 0; t < threadCount; t++) {
            ByteBuffer block = ByteBuffer.allocate(8192);
            for (int h = 0; h < headersPerBlock; h++) {
                String name = "t" + t + "-h" + h;
                String value = expectedValue(name, valueLength);
                // Literal Header Field without Indexing - New Name
                block.put((byte) 0x00);
                writeRawString(block, name);
                if (h % 2 == 0) {
                    writeRawString(block, value);
                } else {
                    Assert.assertTrue(HPackHuffman.encode(block, value, false));
                }
            }
            block.flip();
            blocks[t] = new byte[block.remaining()];
            block.get(blocks[t]);
        }

        final AtomicInteger decodedCount = new AtomicInteger();
        final AtomicReference<String> failure = new AtomicReference<>();

        final HpackDecoder decoder = new HpackDecoder();
        decoder.setMaxHeaderCount(-1);
        decoder.setMaxHeaderSize(-1);
        decoder.setHeaderEmitter(new HpackDecoder.HeaderEmitter() {
            @Override
            public void emitHeader(String name, String value) {
                String expected = expectedValue(name, valueLength);
                if (!expected.equals(value)) {
                    failure.compareAndSet(null, "Header [" + name + "] had value [" + value +
                            "] rather than [" + expected + "]");
                }
                decodedCount.incrementAndGet();
            }
            @Override
            public void setHeaderException(StreamException streamException) {
                // NO-OP
            }
            @Override
            public void validateHeaders() throws StreamException {
                // NO-OP
            }
        });

        final CountDownLatch startLatch = new CountDownLatch(1);
        Thread[] threads = new Thread[threadCount];
        for (int t = 0; t < threadCount; t++) {
            final byte[] block = blocks[t];
            threads[t] = new Thread() {
                @Override
                public void run() {
                    try {
                        startLatch.await();
                        for (int i = 0; i < iterations && failure.get() == null; i++) {
                            ByteBuffer input = ByteBuffer.wrap(block);
                            decoder.decode(input);
                            if (input.hasRemaining()) {
                                failure.compareAndSet(null, "Incomplete decode with [" +
                                        input.remaining() + "] bytes remaining");
                            }
                        }
                    } catch (Throwable e) {
                        failure.compareAndSet(null, "Decoding failed: " + e.toString());
                    }
                }
            };
            threads[t].start();
        }
        startLatch.countDown();
        for (Thread thread : threads) {
            thread.join();
        }

        Assert.assertNull(failure.get(), failure.get());
        Assert.assertEquals(threadCount * iterations * headersPerBlock, decodedCount.get());
    }


    private static String expectedValue(String name, int length) {
        // The thread number is the first digit of the name
        char c = (char) ('a' + (name.charAt(1) - '0'));
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(c);
        }
        return sb.toString();
    }


    private static void writeRawString(ByteBuffer target, String value) {
        // Length (7-bit prefix, no Huffman encoding) followed by the octets
        target.put((byte) 0x00);
        Hpack.encodeInteger(target, value.length(), 7);
        target.put(value.getBytes(StandardCharsets.ISO_8859_1));
    }


    private void doTestHeaderValueBug60451(String filename) throws HpackException {
        String headerName = "Content-Disposition";
        String headerValue = "attachment;filename=\"" + filename + "\"";
        MimeHeaders headers = new MimeHeaders();
        headers.setValue(headerName).setString(headerValue);
        ByteBuffer output = ByteBuffer.allocate(512);
        HpackEncoder encoder = new HpackEncoder();
        encoder.encode(headers, output);
        output.flip();
        MimeHeaders headers2 = new MimeHeaders();
        HpackDecoder decoder = new HpackDecoder();
        decoder.setHeaderEmitter(new HeadersListener(headers2));
        decoder.decode(output);
        Assert.assertEquals(headerValue, headers2.getHeader(headerName));
    }
}
