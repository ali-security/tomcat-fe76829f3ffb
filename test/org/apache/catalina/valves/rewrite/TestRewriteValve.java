/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.valves.rewrite;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.io.Reader;
import java.io.StringReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.servlets.DefaultServlet;
import org.apache.catalina.startup.TesterServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.buf.ByteChunk;

/*
 * Implementation note:
 *
 * A number of these tests involve the rewrite valve returning a HTTP Location
 * header that include un-encoded UTF-8 bytes. How the HTTP client handles these
 * depends on the default character encoding configured for the JVM running the
 * test. The tests expect the client to be configured with UTF-8 as the default
 * encoding. Use of any other encoding is likely to lead to test failures.
 */
public class TestRewriteValve extends TomcatBaseTest {

    @Test
    public void testNoRewrite() throws Exception {
        doTestRewrite("", "/a/%255A", "/a/%255A");
    }

    @Test
    public void testBackslashPercentSign() throws Exception {
        doTestRewrite("RewriteRule ^(.*) /a/\\%5A", "/", "/a/%5A");
    }

    @Test
    public void testNoopRewrite() throws Exception {
        doTestRewrite("RewriteRule ^(.*) $1", "/a/%255A", "/a/%255A");
    }

    @Test
    public void testPathRewrite() throws Exception {
        doTestRewrite("RewriteRule ^/b(.*) /a$1", "/b/%255A", "/a/%255A");
    }

    @Test
    public void testNonNormalizedPathRewrite() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /b/../a/$1", "/b/%255A", "/b/../a/%255A");
    }

    @Test
    public void testChainMatch() throws Exception {
        // The first rule matches so the chained (second) rule is applied to the result
        doTestRewrite("RewriteRule ^/a(.*) /b$1 [C]\n" +
                "RewriteRule ^/b(.*) /c$1", "/a/x", "/c/x");
    }

    @Test
    public void testChainHeadNoMatch() throws Exception {
        // The first rule does not match so the whole chain, including the
        // terminal rule that would otherwise match, must be skipped. If the
        // terminal rule were incorrectly applied the request would be rewritten
        // to /W/x.
        doTestRewrite("RewriteRule ^/never(.*) /c$1 [C]\n" +
                "RewriteRule ^/c(.*) /W$1", "/c/x", "/c/x");
    }

    @Test
    public void testChainMiddleNoMatch() throws Exception {
        // The first rule matches but the second (chained) rule does not, so the
        // rest of the chain, including the terminal rule, must be skipped and
        // the result of the first rule is retained. If the terminal rule were
        // incorrectly applied the request would be rewritten to /W/y.
        doTestRewrite("RewriteRule ^/a(.*) /c$1 [C]\n" +
                "RewriteRule ^/nomatch(.*) /x$1 [C]\n" +
                "RewriteRule ^/c(.*) /W$1", "/a/y", "/c/y");
    }

    @Test
    public void testChainAtEndNoMatch() throws Exception {
        // The last rule of the configuration has the chain flag. If the head
        // of the chain does not match, the rest of the chain must be skipped
        // even though no terminal rule follows. If it were not, the request
        // would be rewritten to /W/x.
        doTestRewrite("RewriteRule ^/never(.*) /c$1 [C]\n" +
                "RewriteRule ^/c(.*) /W$1 [C]", "/c/x", "/c/x");
    }

    @Test
    public void testNextRestartsAtFirstRule() throws Exception {
        // [N] must restart the rule processing with the first rule. If it
        // restarted with the second rule, the first rule would never be
        // applied to /c/x and the result would be /c/x rather than /c/y.
        doTestRewrite("RewriteRule ^/c/x$ /c/y\n" +
                "RewriteRule ^/c/w$ /c/x [N]", "/c/w", "/c/y");
    }

    @Test
    public void testNextRestartsAtFirstRuleForbidden() throws Exception {
        // CVE-2026-65927. As above but the first rule is a security check. If
        // [N] restarted with the second rule, /c/secret would be served.
        doTestRewriteStatus("RewriteRule ^/c/secret$ - [F]\n" +
                "RewriteRule ^/c/public$ /c/secret [N]", "/c/public",
                HttpServletResponse.SC_FORBIDDEN);
    }

    @Test
    public void testRedirectQueryStringRemove() throws Exception {
        // A trailing '?' removes the original query string and is not
        // included in the redirect
        doTestRedirect("RewriteRule ^/from/a$ /to/b? [R]", "/redirect/from/a?je=2",
                "/redirect/to/b", 302);
    }

    @Test
    public void testParseStopsOnReadError() throws Exception {
        // An IOException while reading the configuration stops the parsing
        // rather than continuing (and possibly looping) with the next line
        final int[] reads = new int[1];
        Reader reader = new Reader() {
            private final Reader delegate = new StringReader("RewriteRule ^/a$ /b\n");

            @Override
            public int read(char[] cbuf, int off, int len) throws IOException {
                reads[0]++;
                if (reads[0] == 1) {
                    throw new IOException("Simulated read error");
                }
                return delegate.read(cbuf, off, len);
            }

            @Override
            public void close() throws IOException {
                delegate.close();
            }
        };
        RewriteValve rewriteValve = new RewriteValve() {
            {
                containerLog = LogFactory.getLog(RewriteValve.class);
            }
        };
        rewriteValve.parse(new BufferedReader(reader));
        Assert.assertEquals(1, reads[0]);
        Assert.assertEquals(0, rewriteValve.rules.length);
    }

    @Test
    public void testParseStopsOnPersistentReadError() throws Exception {
        // A reader that always fails must not make the parsing spin forever
        final int[] reads = new int[1];
        Reader reader = new Reader() {
            @Override
            public int read(char[] cbuf, int off, int len) throws IOException {
                reads[0]++;
                if (reads[0] > 100) {
                    // Safety net so that a broken parse() still terminates
                    return -1;
                }
                throw new IOException("Simulated read error");
            }

            @Override
            public void close() throws IOException {
                // NO-OP
            }
        };
        RewriteValve rewriteValve = new RewriteValve() {
            {
                containerLog = LogFactory.getLog(RewriteValve.class);
            }
        };
        rewriteValve.parse(new BufferedReader(reader));
        Assert.assertEquals(1, reads[0]);
    }

    @Test(timeout = 30000)
    public void testRewriteRuleNextLoopIsBounded() throws Exception {
        // Two next rules [N] rewriting back and forth, never reaching a
        // state at which rewriting stops by itself
        String config = "RewriteRule ^/c/x$ /c/y [N]\n" + "RewriteRule ^/c/y$ /c/x [N]\n";

        // Rewriting must stop after a bounded number of rounds and the
        // request must complete. It must fail closed rather than be
        // dispatched with a URL that the remaining rules have not seen.
        Assert.assertEquals(500, doTestNextRounds(config, "/c/x"));
    }

    @Test(timeout = 30000)
    public void testRewriteRuleNextSingleRuleLoopIsBounded() throws Exception {
        // A single next rule [N] that matches its own result. Before the fix
        // for CVE-2026-65927 the restart at the second rule ended the
        // processing; now that [N] restarts at the first rule the number of
        // rounds has to be bounded.
        Assert.assertEquals(500, doTestNextRounds("RewriteRule ^/c/(x|y)$ /c/y [N]\n", "/c/x"));
    }

    @Test(timeout = 30000)
    public void testRewriteRuleNextSelfMatchIsBounded() throws Exception {
        // A next rule [N] at index 0 that matches its own output. The rule
        // is applied again on every round and the URL never changes.
        String config = "RewriteRule ^/c/(.*)$ /c/$1 [N]\n";

        CountingServlet.COUNT.set(0);
        Assert.assertEquals(500, doTestNextRounds(config, "/c/x"));
        // Failing closed means the request is not passed to the servlet
        Assert.assertEquals(0, CountingServlet.COUNT.get());
    }

    private static final String NEXT_THEN_FORBIDDEN =
            "RewriteRule ^/c/a/(.*)$ /c/$1 [N]\n" + "RewriteRule ^/c/secret$ - [F]\n";

    @Test(timeout = 30000)
    public void testRewriteRuleNextWithinBoundThenForbidden() throws Exception {
        // The next rule converges, needing one round per path segment, and
        // the later forbidden rule applies to the final URL
        Assert.assertEquals(403, doTestNextRounds(NEXT_THEN_FORBIDDEN, "/c/" + repeat("a/", 10) + "secret"));
    }

    @Test(timeout = 30000)
    public void testRewriteRuleNextBeyondBoundDoesNotBypassForbidden() throws Exception {
        // Beyond the bound the request must not reach the servlet with a
        // URL that the forbidden rule has not been applied to
        Assert.assertEquals(500, doTestNextRounds(NEXT_THEN_FORBIDDEN, "/c/" + repeat("a/", 1100) + "secret"));
    }

    private static String repeat(String s, int count) {
        StringBuilder sb = new StringBuilder(s.length() * count);
        for (int i = 0; i < count; i++) {
            sb.append(s);
        }
        return sb.toString();
    }

    private int doTestNextRounds(String config, String path) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);
        rewriteValve.setConfiguration(config);

        Tomcat.addServlet(ctx, "counting", new CountingServlet());
        ctx.addServletMappingDecoded("/c/*", "counting");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        return methodUrl("http://localhost:" + getPort() + path, res, DEFAULT_CLIENT_TIMEOUT_MS, null, null,
                "GET", true);
    }

    public static class CountingServlet extends TesterServlet {
        private static final long serialVersionUID = 1L;

        static final AtomicInteger COUNT = new AtomicInteger();

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            COUNT.incrementAndGet();
            super.doGet(req, resp);
        }
    }

    // BZ 57863
    @Test
    public void testRewriteMap01() throws Exception {
        doTestRewrite("RewriteMap mapa org.apache.catalina.valves.rewrite.TesterRewriteMapA\n" +
                "RewriteRule /b/(.*).html$ /c/${mapa:$1}", "/b/a.html", "/c/aa");
    }

    @Test
    public void testRewriteMap02() throws Exception {
        doTestRewrite("RewriteMap mapa org.apache.catalina.valves.rewrite.TesterRewriteMapA\n" +
                "RewriteRule /b/(.*).html$ /c/${mapa:$1|dd}", "/b/x.html", "/c/dd");
    }

    @Test
    public void testRewriteServerVar() throws Exception {
        doTestRewrite("RewriteRule /b/(.*).html$ /c%{SERVLET_PATH}", "/b/x.html", "/c/b/x.html");
    }

    @Test
    public void testRewriteEnvVarAndServerVar() throws Exception {
        System.setProperty("some_variable", "something");
        doTestRewrite("RewriteRule /b/(.*).html$ /c/%{ENV:some_variable}%{SERVLET_PATH}",
                "/b/x.html", "/c/something/b/x.html");
    }

    @Test
    public void testRewriteServerVarAndEnvVar() throws Exception {
        System.setProperty("some_variable", "something");
        doTestRewrite("RewriteRule /b/(.*).html$ /c%{SERVLET_PATH}/%{ENV:some_variable}",
                "/b/x.html", "/c/b/x.html/something");
    }

    @Test
    public void testRewriteMissingCurlyBraceOnVar() throws Exception {
        try {
            doTestRewrite("RewriteRule /b/(.*).html$ /c%_{SERVLET_PATH}", "/b/x.html", "/c");
            Assert.fail("IAE expected.");
        } catch (java.lang.IllegalArgumentException e) {
            // expected as %_{ is invalid
        }
    }

    @Test
    public void testRewriteMissingCurlyBraceOnMapper() throws Exception {
        try {
            doTestRewrite("RewriteRule /b/(.*).html$ /c$_{SERVLET_PATH}", "/b/x.html", "/c");
            Assert.fail("IAE expected.");
        } catch (java.lang.IllegalArgumentException e) {
            // expected as $_{ is invalid
        }
    }

    // https://bz.apache.org/bugzilla/show_bug.cgi?id=60013
    public void testRewriteWithEncoding02() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*)$ /c/?param=$1 [L]",
                "/b/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95", "/c/", "param=\u5728\u7EBF\u6D4B\u8BD5");
    }

    @Test
    public void testNonAsciiPath() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1", "/b/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }

    @Test
    public void testNonAsciiPathRedirect() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1 [R]",
                "/b/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }

    @Test
    public void testQueryStringTargetOnly() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1?je=2", "/b/id=1", "/c/id=1", "je=2");
    }

    @Test
    public void testQueryStringTargetOnlyQSA() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1?je=2 [QSA]", "/b/id=1", "/c/id=1", "je=2");
    }

    @Test
    public void testQueryStringTargetOnlyQS() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c?$1", "/b/id=1", "/c", "id=1");
    }

    @Test
    public void testQueryStringTargetOnlyQSAQS() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c?$1 [QSA]", "/b/id=1", "/c", "id=1");
    }

    @Test
    public void testQueryStringSourceOnly() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1", "/b/d?id=1", "/c/d", "id=1");
    }

    @Test
    public void testQueryStringSourceOnlyQSA() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1 [QSA]", "/b/d?id=1", "/c/d", "id=1");
    }

    @Test
    public void testQueryStringSourceAndTarget() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1?id=1", "/b/d?je=2", "/c/d", "id=1");
    }

    @Test
    public void testQueryStringSourceAndTargetQSA() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1?id=1 [QSA]", "/b/d?je=2", "/c/d", "id=1&je=2");
    }

    @Test
    public void testQueryStringEncoded01() throws Exception {
        doTestRewrite("RewriteCond %{QUERY_STRING} a=(.*)\nRewriteRule ^/b.*$ /%1", "/b?a=c", "/c", "a=c");
    }

    @Test
    public void testQueryStringEncoded02() throws Exception {
        doTestRewrite("RewriteCond %{QUERY_STRING} a=(.*)\nRewriteRule ^/b.*$ /z/%1", "/b?a=%2e%2e%2fc%2faAbB",
                "/z/%2e%2e%2fc%2faAbB", "a=%2e%2e%2fc%2faAbB");
    }

    @Test
    public void testQueryStringRemove() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1?", "/b/d?id=1", "/c/d", null);
    }

    @Test
    public void testQueryStringRemoveInvalid() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1?", "/b/d?=1", "/c/d", null);
    }

    @Test
    public void testNonAsciiQueryString() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c?$1",
                "/b/id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95",
                "/c", "id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringAndPath() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/$1?$2",
                "/b/%E5%9C%A8%E7%BA%BF/id=%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF", "id=%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringAndRedirect() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c?$1 [R]",
                "/b/id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95",
                "/c", "id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringAndPathAndRedirect() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/$1?$2 [R]",
                "/b/%E5%9C%A8%E7%BA%BF/id=%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF", "id=%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringWithB() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*)/id=(.*) /c?filename=$1&id=$2 [B]",
                "/b/file01/id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95", "/c",
                "filename=file01&id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringAndPathAndRedirectWithB() throws Exception {
        // Note the double encoding of the result (httpd produces the same result)
        doTestRewrite("RewriteRule ^/b/(.*)/(.*)/id=(.*) /c/$1?filename=$2&id=$3 [B,R]",
                "/b/%E5%9C%A8%E7%BA%BF/file01/id=%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF",
                "filename=file01&id=%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testUtf8WithBothQsFlagsNone() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [B]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsR() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsRB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsRNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,NE]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", null);
    }


    @Test
    public void testUtf8WithBothQsFlagsRBNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B,NE]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", null);
    }


    @Test
    public void testUtf8WithBothQsFlagsBQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [B,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1",
                "id=%C2%A1&di=%C2%AE");
    }


    @Test
    public void testUtf8WithBothQsFlagsRQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1",
                "id=%C2%A1&di=%C2%AE");
    }


    @Test
    public void testUtf8WithBothQsFlagsRBQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1",
                "id=%C2%A1&di=%C2%AE");
    }


    @Test
    public void testUtf8WithBothQsFlagsRNEQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,NE,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", null);
    }


    @Test
    public void testUtf8WithBothQsFlagsRBNEQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B,NE,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", null);
    }


    @Test
    public void testUtf8WithOriginalQsFlagsNone() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1",
                "/b/%C2%A1?id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithOriginalQsFlagsB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [B]",
                "/b/%C2%A1?id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithOriginalQsFlagsR() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R]",
                "/b/%C2%A1?id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithOriginalQsFlagsRB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,B]",
                "/b/%C2%A1?id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithOriginalQsFlagsRNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,NE]",
                "/b/%C2%A1?id=%C2%A1", null);
    }


    @Test
    public void testUtf8WithOriginalQsFlagsRBNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,B,NE]",
                "/b/%C2%A1?id=%C2%A1", null);
    }


    @Test
    public void testUtf8WithRewriteQsFlagsNone() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithRewriteQsFlagsB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [B]",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithRewriteQsFlagsR() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R]",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1",
                "id=%C2%A1&di=%C2%AE");
    }


    @Test
    public void testUtf8WithRewriteQsFlagsRB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B]",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithRewriteQsFlagsRNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,NE]",
                "/b/%C2%A1/id=%C2%A1", null);
    }


    @Test
    public void testUtf8WithRewriteQsFlagsRBNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B,NE]",
                "/b/%C2%A1/id=%C2%A1", null);
    }


    @Test
    public void testUtf8WithRewriteQsFlagsQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [QSA]",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1",
                "id=%C2%A1");
    }


    @Test
    public void testUtf8FlagsNone() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1", "/b/%C2%A1", "/c/%C2%A1%C2%A1");
    }


    @Test
    public void testUtf8FlagsB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [B]", "/b/%C2%A1", "/c/%C2%A1%C2%A1");
    }


    @Test
    public void testUtf8FlagsR() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R]", "/b/%C2%A1", "/c/%C2%A1%C2%A1");
    }


    @Test
    public void testUtf8FlagsRB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,B]", "/b/%C2%A1", "/c/%C2%A1%C2%A1");
    }


    @Test
    public void testUtf8FlagsRNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,NE]", "/b/%C2%A1", null);
    }


    @Test
    public void testUtf8FlagsRBNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,B,NE]", "/b/%C2%A1", null);
    }


    @Test
    public void testFlagsNC() throws Exception {
        // https://bz.apache.org/bugzilla/show_bug.cgi?id=60116
        doTestRewrite("RewriteCond %{QUERY_STRING} a=([a-z]*) [NC]\n"
                + "RewriteRule .* - [E=X-Test:%1]",
                    "/c?a=aAa", "/c", "a=aAa", "aAa");
    }


    @Test
    public void testHostRewrite() throws Exception {
        // Based on report from users list that ':' was encoded and breaking
        // the redirect
        doTestRewrite("RewriteRule ^/b(.*) http://%{HTTP_HOST}:%{SERVER_PORT}/a$1 [R]",
                "/b/%255A", "/a/%255A");
    }


    @Test
    public void testDefaultRedirect() throws Exception {
        doTestRedirect("RewriteRule ^/from/a$ /to/b [R]", "/redirect/from/a", "/redirect/to/b",
                302);
    }


    @Test
    public void testTempRedirect() throws Exception {
        doTestRedirect("RewriteRule ^/from/a$ /to/b [R=temp]", "/redirect/from/a", "/redirect/to/b",
                302);
    }


    @Test
    public void testPermanentRedirect() throws Exception {
         // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b [R=permanent]", "/redirect/from/a", "/redirect/to/b",
                301);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    @Test
    public void testSeeotherRedirect() throws Exception {
         // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b [R=seeother]", "/redirect/from/a", "/redirect/to/b",
                303);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    @Test
    public void test307Redirect() throws Exception {
         // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b [R=307]", "/redirect/from/a", "/redirect/to/b",
                307);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    @Test
    public void testBackReferenceRewrite() throws Exception {
        doTestRewrite("RewriteRule ^/b/(rest)?$ /c/$1", "/b/rest", "/c/rest");
    }


    @Test
    public void testEmptyBackReferenceRewrite() throws Exception {
        doTestRewrite("RewriteRule ^/b/(rest)?$ /c/$1", "/b/", "/c/");
    }


    private void doTestRewrite(String config, String request, String expectedURI) throws Exception {
        doTestRewrite(config, request, expectedURI, null);
    }


    private void doTestRewrite(String config, String request, String expectedURI,
            String expectedQueryString) throws Exception {
        doTestRewrite(config, request, expectedURI, expectedQueryString, null);
    }


    private void doTestRewrite(String config, String request, String expectedURI,
            String expectedQueryString, String expectedAttributeValue) throws Exception {

        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration(config);

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/a/Z", "snoop");
        ctx.addServletMappingDecoded("/a/%5A", "snoop");
        ctx.addServletMappingDecoded("/c/*", "snoop");
        Tomcat.addServlet(ctx, "default", new DefaultServlet());
        ctx.addServletMappingDecoded("/", "default");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + request, res, null);
        res.setCharset(StandardCharsets.UTF_8);

        if (expectedURI == null) {
            // Rewrite is expected to fail. Probably because invalid characters
            // were written into the request target
            Assert.assertEquals(400, rc);
        } else {
            // If there is an expected URI, the request should be successful
            Assert.assertEquals(200, rc);
            String body = res.toString();
            RequestDescriptor requestDesc = SnoopResult.parse(body);
            String requestURI = requestDesc.getRequestInfo("REQUEST-URI");
            Assert.assertEquals(expectedURI, requestURI);

            if (expectedQueryString == null) {
                Assert.assertTrue(requestDesc.getParams().isEmpty());
            } else {
                String queryString = requestDesc.getRequestInfo("REQUEST-QUERY-STRING");
                Assert.assertEquals(expectedQueryString, queryString);
            }

            if (expectedAttributeValue != null) {
                String attributeValue = requestDesc.getAttribute("X-Test");
                Assert.assertEquals(expectedAttributeValue, attributeValue);
            }
        }
    }

    private void doTestRewriteStatus(String config, String request, int expectedStatusCode)
            throws Exception {

        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration(config);

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/c/*", "snoop");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + request, res, null);
        res.setCharset(StandardCharsets.UTF_8);
        Assert.assertEquals(res.toString(), expectedStatusCode, rc);
    }


    private void doTestRedirect(String config, String request, String expectedURI,
        int expectedStatusCode) throws Exception {

        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("redirect", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration(config);

        Tomcat.addServlet(ctx, "tester", new TesterServlet());
        ctx.addServletMappingDecoded("/from/a", "tester");
        ctx.addServletMappingDecoded("/to/b", "tester");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        Map<String, List<String>> resHead = new HashMap<>();
        int rc = methodUrl("http://localhost:" + getPort() + request, res,
                DEFAULT_CLIENT_TIMEOUT_MS, null, resHead, "GET", false);
        res.setCharset(StandardCharsets.UTF_8);

        if (expectedURI == null) {
            // Rewrite is expected to fail. Probably because invalid characters
            // were written into the request target
            Assert.assertEquals(400, rc);
        } else {
            List<String> locations = resHead.get("Location");
            Assert.assertFalse(locations.isEmpty());
            String redirectURI = locations.get(0);
            Assert.assertEquals(expectedURI, redirectURI);
            Assert.assertEquals(expectedStatusCode, rc);
        }
    }


    @Test
    public void testEncodedUriSimple() throws Exception {
        doTestRewriteWithEncoding("aaa");
    }


    @Test
    public void testEncodedUriEncodedQuestionMark01() throws Exception {
        doTestRewriteWithEncoding("a%3fa");
    }


    @Test
    public void testEncodedUriEncodedQuestionMark02() throws Exception {
        doTestRewriteWithEncoding("%3faa");
    }


    @Test
    public void testEncodedUriEncodedQuestionMark03() throws Exception {
        doTestRewriteWithEncoding("aa%3f");
    }


    @Test
    public void testEncodedUriEncodedQuestionMarkAndQueryString() throws Exception {
        doTestRewriteWithEncoding("a%3fa?b=c", "a%3fa", "b=c");
    }


    @Test
    public void testEncodedUriEncodedSemicolon01() throws Exception {
        doTestRewriteWithEncoding("a%3ba");
    }


    @Test
    public void testEncodedUriEncodedSemicolon02() throws Exception {
        doTestRewriteWithEncoding("%3baa");
    }


    @Test
    public void testEncodedUriEncodedSemicolon03() throws Exception {
        doTestRewriteWithEncoding("aa%3b");
    }


    private void doTestRewriteWithEncoding(String segment) throws Exception {
        doTestRewriteWithEncoding(segment, segment, null);
    }

    private void doTestRewriteWithEncoding(String segment, String expectedSegment, String expectedQueryString)
            throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        tomcat.getHost().getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration("RewriteRule ^/source/(.*)$ /target/$1");

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/target/*", "snoop");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/source/" + segment, res, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);

        res.setCharset(StandardCharsets.UTF_8);
        String body = res.toString();
        Assert.assertTrue(body, body.contains("REQUEST-URI: /target/" + expectedSegment));
        Assert.assertTrue(body, body.contains("PATH-INFO: /" +
                URLDecoder.decode(expectedSegment, "UTF-8")));
        Assert.assertTrue(body, body.contains("REQUEST-QUERY-STRING: " + expectedQueryString));
    }


    @Test
    public void testEncodedQuestionMarkDoesNotBypassForbiddenRule() throws Exception {
        doTestRewriteForbiddenBypass("secret%3fx");
    }


    @Test
    public void testEncodedSemicolonDoesNotBypassForbiddenRule() throws Exception {
        doTestRewriteForbiddenBypass("secret%3bx");
    }


    private void doTestRewriteForbiddenBypass(String segment) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        tomcat.getHost().getPipeline().addValve(rewriteValve);

        // The second rule blocks access to the protected resource
        rewriteValve.setConfiguration("RewriteRule ^/source/(.*)$ /target/$1\n" +
                "RewriteRule ^/target/secret$ - [F]");

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/target/secret", "snoop");

        tomcat.start();

        // Direct access to the protected resource is blocked by the rules
        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/source/secret", res, null);
        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, rc);

        // An encoded '?' or ';' must not be re-interpreted after the rules have
        // been applied and so must not provide access to the protected resource
        res.recycle();
        rc = getUrl("http://localhost:" + getPort() + "/source/" + segment, res, null);
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        res.setCharset(StandardCharsets.UTF_8);
        String body = res.toString();
        Assert.assertFalse(body, body.contains("REQUEST-URI: /target/secret"));
    }


    /*
     * Path parameters inserted by a rewrite rule are still removed from the
     * re-written URL (and made available as path parameters) even though path
     * parameters are no longer stripped from the decoded URI of an in-memory
     * request.
     */
    @Test
    public void testPathParameterInSubstitution() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        tomcat.getHost().getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration("RewriteRule ^/source/(.*)$ /target/$1;a=1");

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/target/*", "snoop");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/source/xyz", res, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);

        res.setCharset(StandardCharsets.UTF_8);
        String body = res.toString();
        Assert.assertTrue(body, body.contains("REQUEST-URI: /target/xyz"));
        Assert.assertTrue(body, body.contains("REQUEST-PATH-INFO: /xyz"));
        Assert.assertFalse(body, body.contains("a=1"));
    }


    /*
     * A rewrite rule that copies the (still encoded) query string into the
     * path can introduce encoded '.' and '/' characters into the rewritten URL.
     * The rewritten URL has to be decoded before it is normalized. If it is
     * normalized first, the traversal only appears once the URL is decoded and
     * the protection for /WEB-INF/ and /META-INF/ can be bypassed.
     */
    private static final String TRAVERSAL_RULE =
            "RewriteCond %{QUERY_STRING} a=(.*)\nRewriteRule ^/b.*$ /z/%1";
    private static final String TRAVERSAL_PUBLIC_CONTENT = "public-content";
    private static final String TRAVERSAL_SECRET_CONTENT = "secret-content";
    private static final String TRAVERSAL_UPLOAD_CONTENT = "uploaded-content";


    @Test
    public void testEncodedTraversalToWebInfGet() throws Exception {
        doTestEncodedTraversalGet("WEB-INF");
    }


    @Test
    public void testEncodedTraversalToMetaInfGet() throws Exception {
        doTestEncodedTraversalGet("META-INF");
    }


    @Test
    public void testEncodedTraversalToWebInfPut() throws Exception {
        doTestEncodedTraversalPut("WEB-INF");
    }


    @Test
    public void testEncodedTraversalToMetaInfPut() throws Exception {
        doTestEncodedTraversalPut("META-INF");
    }


    private void doTestEncodedTraversalGet(String protectedDir) throws Exception {
        File docBase = createTraversalDocBase(protectedDir);
        startTraversalContext(docBase);

        // The rule is active: an encoded traversal to a resource that is not
        // protected is decoded and normalized and the resource is served.
        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/b?a=%2e%2e%2fpublic.txt", res, null);
        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertEquals(TRAVERSAL_PUBLIC_CONTENT, res.toString());

        // An encoded traversal into the protected directory must be blocked
        res.recycle();
        rc = getUrl("http://localhost:" + getPort() + "/b?a=%2e%2e%2f" + protectedDir +
                "%2fsecret.txt", res, null);
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        Assert.assertFalse(res.toString(), res.toString().contains(TRAVERSAL_SECRET_CONTENT));

        // Mixed case encoding must not make any difference
        res.recycle();
        rc = getUrl("http://localhost:" + getPort() + "/b?a=%2E%2E%2F" + protectedDir +
                "%2Fsecret.txt", res, null);
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        Assert.assertFalse(res.toString(), res.toString().contains(TRAVERSAL_SECRET_CONTENT));
    }


    private void doTestEncodedTraversalPut(String protectedDir) throws Exception {
        File docBase = createTraversalDocBase(protectedDir);
        startTraversalContext(docBase);

        // The rule is active and PUT is enabled: an encoded traversal to a
        // location that is not protected is decoded and normalized and the
        // resource is written.
        File uploaded = new File(docBase, "uploaded.txt");
        int rc = doPut("http://localhost:" + getPort() + "/b?a=%2e%2e%2fuploaded.txt");
        Assert.assertTrue("Unexpected status code [" + rc + "]",
                rc == HttpServletResponse.SC_CREATED || rc == HttpServletResponse.SC_NO_CONTENT);
        Assert.assertTrue(uploaded.isFile());

        // An encoded traversal into the protected directory must be blocked
        File target = new File(docBase, protectedDir + File.separator + "evil.txt");
        rc = doPut("http://localhost:" + getPort() + "/b?a=%2e%2e%2f" + protectedDir + "%2fevil.txt");
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        Assert.assertFalse(target.exists());

        // Nor may an existing protected resource be overwritten
        File secret = new File(docBase, protectedDir + File.separator + "secret.txt");
        rc = doPut("http://localhost:" + getPort() + "/b?a=%2e%2e%2f" + protectedDir + "%2fsecret.txt");
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        Assert.assertEquals(TRAVERSAL_SECRET_CONTENT,
                new String(Files.readAllBytes(secret.toPath()), StandardCharsets.ISO_8859_1));
    }


    private File createTraversalDocBase(String protectedDir) throws IOException {
        File docBase = new File(getTemporaryDirectory(), "rewrite-traversal");
        File dir = new File(docBase, protectedDir);
        Assert.assertTrue(dir.mkdirs());
        Files.write(new File(docBase, "public.txt").toPath(),
                TRAVERSAL_PUBLIC_CONTENT.getBytes(StandardCharsets.ISO_8859_1));
        Files.write(new File(dir, "secret.txt").toPath(),
                TRAVERSAL_SECRET_CONTENT.getBytes(StandardCharsets.ISO_8859_1));
        return docBase;
    }


    private void startTraversalContext(File docBase) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        Context ctx = tomcat.addContext("", docBase.getAbsolutePath());

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);
        rewriteValve.setConfiguration(TRAVERSAL_RULE);

        Wrapper w = Tomcat.addServlet(ctx, "default", new DefaultServlet());
        w.addInitParameter("readonly", "false");
        ctx.addServletMappingDecoded("/", "default");

        tomcat.start();
    }


    private static int doPut(String path) throws IOException {
        HttpURLConnection connection = (HttpURLConnection) new URL(path).openConnection();
        connection.setRequestMethod("PUT");
        connection.setDoOutput(true);
        connection.setReadTimeout(DEFAULT_CLIENT_TIMEOUT_MS);
        try (OutputStream os = connection.getOutputStream()) {
            os.write(TRAVERSAL_UPLOAD_CONTENT.getBytes(StandardCharsets.ISO_8859_1));
        }
        int rc = connection.getResponseCode();
        connection.disconnect();
        return rc;
    }

    @Test
    public void testOrCondDoesNotSkipNonOrCond() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration(
                "RewriteCond %{HTTP_HOST} localhost [OR]\n" +
                        "RewriteCond %{HTTP_HOST} 127.0.0.1\n" +
                        "RewriteCond %{REQUEST_URI} ^/admin\n" +
                "RewriteRule ^(.*) /blocked$1 [R]");

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/other", "snoop");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/other", res, false);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);

        res.setCharset(StandardCharsets.UTF_8);
        String body = res.toString();
        Assert.assertTrue(body, body.contains("REQUEST-URI: /other"));
    }

    @Test
    public void testOrCondSecondMatchDoesNotSkipNonOrCond() throws Exception {
        // The condition after the [OR] matches, the following non-OR
        // condition does not match so the rule must not be applied
        doTestOrCond("RewriteCond %{HTTP_HOST} nomatch [OR]\n" +
                "RewriteCond %{HTTP_HOST} localhost\n" +
                "RewriteCond %{REQUEST_URI} ^/admin\n" +
                "RewriteRule ^(.*) /blocked$1 [R]", false);
    }

    @Test
    public void testOrCondChainDoesNotSkipNonOrCond() throws Exception {
        // (A OR B OR C) AND D where A matches and D does not match
        doTestOrCond("RewriteCond %{HTTP_HOST} localhost [OR]\n" +
                "RewriteCond %{HTTP_HOST} nomatch1 [OR]\n" +
                "RewriteCond %{HTTP_HOST} nomatch2\n" +
                "RewriteCond %{REQUEST_URI} ^/admin\n" +
                "RewriteRule ^(.*) /blocked$1 [R]", false);
    }

    @Test
    public void testOrCondThenNonOrCondMatch() throws Exception {
        // (A OR B) AND C where B and C match so the rule must be applied
        doTestOrCond("RewriteCond %{HTTP_HOST} nomatch [OR]\n" +
                "RewriteCond %{HTTP_HOST} localhost\n" +
                "RewriteCond %{REQUEST_URI} ^/other\n" +
                "RewriteRule ^(.*) /blocked$1 [R]", true);
    }

    @Test
    public void testOrCondFirstMatchThenNonOrCondMatch() throws Exception {
        // (A OR B) AND C where A and C match so the rule must be applied
        doTestOrCond("RewriteCond %{HTTP_HOST} localhost [OR]\n" +
                "RewriteCond %{HTTP_HOST} nomatch\n" +
                "RewriteCond %{REQUEST_URI} ^/other\n" +
                "RewriteRule ^(.*) /blocked$1 [R]", true);
    }

    @Test
    public void testOrCondNoMatch() throws Exception {
        // (A OR B) AND C where neither A nor B match
        doTestOrCond("RewriteCond %{HTTP_HOST} nomatch1 [OR]\n" +
                "RewriteCond %{HTTP_HOST} nomatch2\n" +
                "RewriteCond %{REQUEST_URI} ^/other\n" +
                "RewriteRule ^(.*) /blocked$1 [R]", false);
    }

    private void doTestOrCond(String config, boolean expectRewrite) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration(config);

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/other", "snoop");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/other", res, false);

        if (expectRewrite) {
            Assert.assertEquals(HttpServletResponse.SC_FOUND, rc);
        } else {
            Assert.assertEquals(HttpServletResponse.SC_OK, rc);
            res.setCharset(StandardCharsets.UTF_8);
            String body = res.toString();
            Assert.assertTrue(body, body.contains("REQUEST-URI: /other"));
        }
    }
}
