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

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.SocketTimeoutException;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.connector.Connector;
import org.apache.coyote.AbstractProtocol;
import org.apache.coyote.RequestGroupInfo;
import org.apache.tomcat.util.net.AbstractEndpoint;

/**
 * Tests for HTTP/2 connections that are established with prior knowledge, i.e.
 * where the client sends the HTTP/2 connection preface directly rather than
 * using HTTP upgrade. Such connections start out being processed by an HTTP/1.1
 * processor which must be released once the preface has been identified
 * (CVE-2020-13934).
 */
public class TestHttp2DirectConnection extends Http2TestBase {

    private static final int CONNECTION_COUNT = 20;

    private static final byte[] EMPTY_SETTINGS_FRAME =
        { 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00 };


    @Test
    public void testHttp11ProcessorReleased() throws Exception {
        enableHttp2();
        configureAndStartWebApplication();

        for (int i = 0; i < CONNECTION_COUNT; i++) {
            openClientConnection();
            sendDirectConnectionPreface();

            // Need to read 3 frames
            // - settings (server settings - must be first)
            // - settings ack (for the settings frame in the client preface)
            // - ping
            parser.readFrame(true);
            parser.readFrame(true);
            parser.readFrame(true);

            Assert.assertEquals("0-Settings-[3]-[200]\n" +
                    "0-Settings-End\n" +
                    "0-Settings-Ack\n" +
                    "0-Ping-[0,0,0,0,0,0,0,1]\n",
                    output.getTrace());
            output.clearTrace();

            // There is no initial request with a direct connection so the
            // first request uses stream 1
            sendSimpleGetRequest(1);
            readSimpleGetResponse();
            Assert.assertEquals(getSimpleResponseTrace(1), output.getTrace());
            output.clearTrace();

            // Closing the output stream closes the client connection
            os.close();
        }

        assertHttp11ProcessorsReleased();
    }


    @Test
    public void testHttp2NotEnabled() throws Exception {
        // HTTP/2 is deliberately not enabled for the connector
        configureAndStartWebApplication();

        for (int i = 0; i < CONNECTION_COUNT; i++) {
            openClientConnection();
            sendDirectConnectionPreface();

            // h2c is not available so the server should close the connection
            try {
                input.fill(true, new byte[1]);
                Assert.fail("Connection was not closed by the server");
            } catch (SocketTimeoutException ste) {
                Assert.fail("Connection was not closed by the server");
            } catch (IOException ioe) {
                // Expected
            }
        }

        assertHttp11ProcessorsReleased();
    }


    private void sendDirectConnectionPreface() throws IOException {
        // Write the preface and the (empty) settings frame that must follow it
        // in a single write so the server sees the complete preface when it
        // tries to read the first HTTP/1.1 request line.
        byte[] preface = new byte[Http2Parser.CLIENT_PREFACE_START.length +
                EMPTY_SETTINGS_FRAME.length];
        System.arraycopy(Http2Parser.CLIENT_PREFACE_START, 0, preface, 0,
                Http2Parser.CLIENT_PREFACE_START.length);
        System.arraycopy(EMPTY_SETTINGS_FRAME, 0, preface,
                Http2Parser.CLIENT_PREFACE_START.length, EMPTY_SETTINGS_FRAME.length);
        os.write(preface);
        os.flush();
    }


    private void assertHttp11ProcessorsReleased() throws Exception {
        int processorCount = getRegisteredProcessorCount();

        // Every connection starts with an HTTP/1.1 processor so at least one
        // must have been created (and registered).
        Assert.assertTrue("No HTTP/1.1 processors were registered", processorCount > 0);

        // The connections were made sequentially so if the HTTP/1.1 processor
        // is released at the end of each connection, it will be re-used by the
        // next connection. If it is not released, a new processor will be
        // created (and retained) for every connection.
        Assert.assertTrue("[" + processorCount + "] HTTP/1.1 processors registered after [" +
                CONNECTION_COUNT + "] connections", processorCount < CONNECTION_COUNT / 2);
    }


    private int getRegisteredProcessorCount() throws Exception {
        Connector connector = getTomcatInstance().getConnector();
        AbstractProtocol<?> protocol = (AbstractProtocol<?>) connector.getProtocolHandler();

        Method getHandlerMethod = AbstractProtocol.class.getDeclaredMethod("getHandler");
        getHandlerMethod.setAccessible(true);
        AbstractEndpoint.Handler<?> handler =
                (AbstractEndpoint.Handler<?>) getHandlerMethod.invoke(protocol);

        RequestGroupInfo global = (RequestGroupInfo) handler.getGlobal();

        Field processorsField = RequestGroupInfo.class.getDeclaredField("processors");
        processorsField.setAccessible(true);

        synchronized (global) {
            return ((List<?>) processorsField.get(global)).size();
        }
    }
}
