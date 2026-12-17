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
package org.apache.catalina.realm;

import javax.naming.NamingEnumeration;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;

import org.junit.Assert;
import org.junit.Test;

import org.easymock.Capture;
import org.easymock.EasyMock;

/**
 * Tests for CVE-2021-30640. User provided values must be escaped before they
 * are used to construct LDAP search filters so that a user name containing
 * characters with special meaning in a filter (e.g. a wildcard) can not be
 * used to match a different user.
 */
public class TestJNDIRealmFilterEscape {

    @Test
    public void testUserSearchWildcard() throws Exception {
        Assert.assertEquals("(uid=\\2a)", doUserSearch("*"));
    }


    @Test
    public void testUserSearchPartialWildcard() throws Exception {
        Assert.assertEquals("(uid=adm\\2a)", doUserSearch("adm*"));
    }


    @Test
    public void testUserSearchFilterInjection() throws Exception {
        Assert.assertEquals("(uid=admin\\29\\28|\\28uid=\\2a)", doUserSearch("admin)(|(uid=*"));
    }


    @Test
    public void testUserSearchBackslashAndNul() throws Exception {
        Assert.assertEquals("(uid=a\\5cb\\00c)", doUserSearch("a\\b\0c"));
    }


    @Test
    public void testUserSearchNoEscapingRequired() throws Exception {
        Assert.assertEquals("(uid=bob)", doUserSearch("bob"));
    }


    @Test
    public void testDoFilterEscapingNull() {
        Assert.assertNull(new JNDIRealm().doFilterEscaping(null));
    }


    @Test
    public void testDoRFC2254EncodingSameAsFilterEscaping() {
        JNDIRealm realm = new JNDIRealm();
        String input = "a*b(c)d\\e\0f";
        Assert.assertEquals(realm.doFilterEscaping(input), realm.doRFC2254Encoding(input));
    }


    private String doUserSearch(String username) throws Exception {
        JNDIRealm realm = new JNDIRealm();
        realm.setUserBase("ou=people");
        realm.setUserSearch("(uid={0})");

        @SuppressWarnings("unchecked")
        NamingEnumeration<SearchResult> results = EasyMock.createNiceMock(NamingEnumeration.class);
        EasyMock.expect(Boolean.valueOf(results.hasMore())).andReturn(Boolean.FALSE).anyTimes();
        EasyMock.replay(results);

        Capture<String> filter = new Capture<>();
        DirContext dirContext = EasyMock.createNiceMock(InitialDirContext.class);
        EasyMock.expect(dirContext.search(EasyMock.eq("ou=people"), EasyMock.capture(filter),
                EasyMock.anyObject(SearchControls.class))).andReturn(results);
        EasyMock.replay(dirContext);

        Assert.assertNull(realm.getUserBySearch(dirContext, username, null));
        Assert.assertTrue(filter.hasCaptured());
        return filter.getValue();
    }
}
