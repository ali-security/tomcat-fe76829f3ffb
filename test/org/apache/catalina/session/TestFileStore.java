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
package org.apache.catalina.session;

import java.io.File;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Manager;
import org.apache.catalina.Session;
import org.apache.catalina.startup.LoggingBaseTest;
import org.apache.tomcat.unittest.TesterContext;

/**
 * Checks that {@link FileStore} never reads, writes or deletes a session
 * persistence file located outside of the configured storage directory.
 */
public class TestFileStore extends LoggingBaseTest {

    private static final String STORE_DIR = "store";

    /*
     * Name of a directory that shares the name of the storage directory as a
     * prefix. A simple String prefix comparison of the canonical paths would
     * consider files in this directory to be inside the storage directory.
     */
    private static final String SIBLING_DIR = STORE_DIR + "X";


    @Test
    public void testSaveLoadRemove() throws Exception {
        File storeDir = new File(getTemporaryDirectory(), STORE_DIR);
        FileStore store = createStore(storeDir);

        String id = "0123456789ABCDEF";
        store.save(createSession(store.getManager(), id));

        File sessionFile = new File(storeDir, id + ".session");
        Assert.assertTrue(sessionFile.isFile());
        Assert.assertEquals(1, store.getSize());
        Assert.assertArrayEquals(new String[] { id }, store.keys());

        Session session = store.load(id);
        Assert.assertNotNull(session);
        Assert.assertEquals(id, session.getIdInternal());

        store.remove(id);
        Assert.assertFalse(sessionFile.exists());
        Assert.assertEquals(0, store.getSize());
    }


    @Test
    public void testLoadOutsideStorageDirectory() throws Exception {
        File base = getTemporaryDirectory();
        File evil = plantSession(base, "evil");

        FileStore store = createStore(new File(base, STORE_DIR));

        // The planted file must not be deserialized
        Assert.assertNull(store.load("../evil"));
        Assert.assertNull(store.load(".." + File.separator + "evil"));
        Assert.assertNull(store.load("../" + STORE_DIR + "/../evil"));
        Assert.assertTrue(evil.isFile());
    }


    @Test
    public void testSaveOutsideStorageDirectory() throws Exception {
        File base = getTemporaryDirectory();
        FileStore store = createStore(new File(base, STORE_DIR));

        store.save(createSession(store.getManager(), "../escaped"));

        Assert.assertFalse(new File(base, "escaped.session").exists());
    }


    @Test
    public void testRemoveOutsideStorageDirectory() throws Exception {
        File base = getTemporaryDirectory();
        File evil = plantSession(base, "evil");

        FileStore store = createStore(new File(base, STORE_DIR));

        store.remove("../evil");

        Assert.assertTrue(evil.isFile());
    }


    @Test
    public void testLoadSiblingDirectoryWithCommonPrefix() throws Exception {
        File base = getTemporaryDirectory();
        File evil = plantSession(new File(base, SIBLING_DIR), "evil");

        FileStore store = createStore(new File(base, STORE_DIR));

        Assert.assertNull(store.load("../" + SIBLING_DIR + "/evil"));

        store.remove("../" + SIBLING_DIR + "/evil");
        Assert.assertTrue(evil.isFile());
    }


    @Test
    public void testSaveSiblingDirectoryWithCommonPrefix() throws Exception {
        File base = getTemporaryDirectory();
        File siblingDir = new File(base, SIBLING_DIR);
        Assert.assertTrue(siblingDir.mkdirs());

        FileStore store = createStore(new File(base, STORE_DIR));

        store.save(createSession(store.getManager(), "../" + SIBLING_DIR + "/escaped"));

        Assert.assertFalse(new File(siblingDir, "escaped.session").exists());
    }


    /*
     * Use a store located in the given directory to persist a valid session
     * that an attacker would then try to load via a different store.
     */
    private File plantSession(File dir, String id) throws Exception {
        FileStore planter = createStore(dir);
        planter.save(createSession(planter.getManager(), id));
        File planted = new File(dir, id + ".session");
        Assert.assertTrue(planted.isFile());
        return planted;
    }


    private FileStore createStore(File dir) {
        PersistentManager manager = new PersistentManager();
        manager.setContext(new TesterContext());
        FileStore store = new FileStore();
        manager.setStore(store);
        store.setDirectory(dir.getAbsolutePath());
        return store;
    }


    private StandardSession createSession(Manager manager, String id) {
        StandardSession session = new StandardSession(manager);
        session.setValid(true);
        session.setCreationTime(System.currentTimeMillis());
        session.setMaxInactiveInterval(60);
        session.setId(id, false);
        return session;
    }
}
