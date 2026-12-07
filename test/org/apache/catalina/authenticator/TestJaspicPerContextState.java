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
package org.apache.catalina.authenticator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.security.auth.Subject;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.callback.UnsupportedCallbackException;
import javax.security.auth.message.AuthException;
import javax.security.auth.message.AuthStatus;
import javax.security.auth.message.MessageInfo;
import javax.security.auth.message.MessagePolicy;
import javax.security.auth.message.callback.PasswordValidationCallback;
import javax.security.auth.message.config.AuthConfigFactory;
import javax.security.auth.message.module.ServerAuthModule;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.jaspic.AuthConfigFactoryImpl;
import org.apache.catalina.authenticator.jaspic.SimpleAuthConfigProvider;
import org.apache.catalina.startup.TesterMapRealm;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.codec.binary.Base64;

/*
 * Tests that, when a single JASPIC AuthConfigProvider (e.g. SimpleAuthConfigProvider registered as the default
 * provider) is shared by multiple web applications, each web application authenticates against its own Realm.
 */
public class TestJaspicPerContextState extends TomcatBaseTest {

    private static final String SERVER_AUTH_MODULE_KEY_PREFIX =
            "org.apache.catalina.authenticator.jaspic.ServerAuthModule.";

    private static final String CONTEXT_PATH_A = "/a";
    private static final String CONTEXT_PATH_B = "/b";

    private static final String USER_A = "userA";
    private static final String PWD_A = "pwdA";
    private static final String USER_B = "userB";
    private static final String PWD_B = "pwdB";


    @Test
    public void testDefaultProviderSharedAcrossContexts() throws Exception {
        AuthConfigFactory factory = new AuthConfigFactoryImpl();
        AuthConfigFactory.setFactory(factory);
        try {
            // Register SimpleAuthConfigProvider as the default provider for all web applications
            new SimpleAuthConfigProvider(createProperties(TesterBasicServerAuthModule.class), factory);

            setUpContexts();

            // First web application to authenticate a request
            doRequest(CONTEXT_PATH_A, USER_A, PWD_A, HttpServletResponse.SC_OK, "OK:" + USER_A);

            // Users of web application A must not be able to authenticate to web application B
            doRequest(CONTEXT_PATH_B, USER_A, PWD_A, HttpServletResponse.SC_UNAUTHORIZED, null);

            // Users of web application B must be able to authenticate to web application B
            doRequest(CONTEXT_PATH_B, USER_B, PWD_B, HttpServletResponse.SC_OK, "OK:" + USER_B);

            // Users of web application B must not be able to authenticate to web application A
            doRequest(CONTEXT_PATH_A, USER_B, PWD_B, HttpServletResponse.SC_UNAUTHORIZED, null);
            doRequest(CONTEXT_PATH_A, USER_A, PWD_A, HttpServletResponse.SC_OK, "OK:" + USER_A);
        } finally {
            AuthConfigFactory.setFactory(null);
        }
    }


    @Test
    public void testDefaultProviderSharedAcrossContextsReverseOrder() throws Exception {
        AuthConfigFactory factory = new AuthConfigFactoryImpl();
        AuthConfigFactory.setFactory(factory);
        try {
            new SimpleAuthConfigProvider(createProperties(TesterBasicServerAuthModule.class), factory);

            setUpContexts();

            doRequest(CONTEXT_PATH_B, USER_B, PWD_B, HttpServletResponse.SC_OK, "OK:" + USER_B);
            doRequest(CONTEXT_PATH_A, USER_B, PWD_B, HttpServletResponse.SC_UNAUTHORIZED, null);
            doRequest(CONTEXT_PATH_A, USER_A, PWD_A, HttpServletResponse.SC_OK, "OK:" + USER_A);
            doRequest(CONTEXT_PATH_B, USER_A, PWD_A, HttpServletResponse.SC_UNAUTHORIZED, null);
        } finally {
            AuthConfigFactory.setFactory(null);
        }
    }


    @Test
    public void testProviderChangeClearsCachedState() throws Exception {
        AuthConfigFactory factory = new AuthConfigFactoryImpl();
        AuthConfigFactory.setFactory(factory);
        try {
            new SimpleAuthConfigProvider(createProperties(TesterBasicServerAuthModule.class), factory);

            setUpContexts();

            doRequest(CONTEXT_PATH_A, USER_A, PWD_A, HttpServletResponse.SC_OK, "OK:" + USER_A);
            doRequest(CONTEXT_PATH_B, USER_B, PWD_B, HttpServletResponse.SC_OK, "OK:" + USER_B);

            // Replace the default provider. The cached per web application state must not be used any more.
            new SimpleAuthConfigProvider(createProperties(TesterDenyAllServerAuthModule.class), factory);

            doRequest(CONTEXT_PATH_A, USER_A, PWD_A, HttpServletResponse.SC_UNAUTHORIZED, null);
            doRequest(CONTEXT_PATH_B, USER_B, PWD_B, HttpServletResponse.SC_UNAUTHORIZED, null);

            // Restore a working provider
            new SimpleAuthConfigProvider(createProperties(TesterBasicServerAuthModule.class), factory);

            doRequest(CONTEXT_PATH_B, USER_A, PWD_A, HttpServletResponse.SC_UNAUTHORIZED, null);
            doRequest(CONTEXT_PATH_B, USER_B, PWD_B, HttpServletResponse.SC_OK, "OK:" + USER_B);
            doRequest(CONTEXT_PATH_A, USER_B, PWD_B, HttpServletResponse.SC_UNAUTHORIZED, null);
            doRequest(CONTEXT_PATH_A, USER_A, PWD_A, HttpServletResponse.SC_OK, "OK:" + USER_A);
        } finally {
            AuthConfigFactory.setFactory(null);
        }
    }


    private void setUpContexts() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        addContext(tomcat, CONTEXT_PATH_A, USER_A, PWD_A);
        addContext(tomcat, CONTEXT_PATH_B, USER_B, PWD_B);
        tomcat.start();
    }


    private static void addContext(Tomcat tomcat, String contextPath, String user, String password) {
        // No file system docBase required
        Context ctx = tomcat.addContext(contextPath, null);

        Tomcat.addServlet(ctx, "user", new UserServlet());
        ctx.addServletMappingDecoded("/*", "user");

        // Each web application has its own Realm with its own users
        TesterMapRealm realm = new TesterMapRealm();
        realm.addUser(user, password);
        ctx.setRealm(realm);

        ctx.getPipeline().addValve(new NonLoginAuthenticator());
    }


    private static Map<String,String> createProperties(Class<? extends ServerAuthModule> moduleClass) {
        Map<String,String> properties = new HashMap<>();
        properties.put(SERVER_AUTH_MODULE_KEY_PREFIX + "1", moduleClass.getName());
        return properties;
    }


    private void doRequest(String contextPath, String user, String password, int expectedRC, String expectedBody)
            throws Exception {
        Map<String,List<String>> reqHeaders = new HashMap<>();
        List<String> auth = new ArrayList<>();
        String credentials = user + ":" + password;
        auth.add("Basic " + Base64.encodeBase64String(credentials.getBytes(StandardCharsets.ISO_8859_1)));
        reqHeaders.put("Authorization", auth);

        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + contextPath + "/test", bc, reqHeaders, null);

        Assert.assertEquals("Unexpected status code for user [" + user + "] accessing [" + contextPath + "]",
                expectedRC, rc);
        if (expectedBody != null) {
            Assert.assertEquals(expectedBody, bc.toString());
        }
    }


    private static class UserServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            resp.setContentType("text/plain");
            resp.getWriter().print("OK:" + req.getRemoteUser());
        }
    }


    /*
     * Minimal BASIC authentication module that validates credentials via the CallbackHandler provided by the
     * container. The CallbackHandler validates the credentials against the Realm of the web application.
     */
    public static class TesterBasicServerAuthModule implements ServerAuthModule {

        private CallbackHandler handler;

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy, CallbackHandler handler,
                @SuppressWarnings("rawtypes") Map options) throws AuthException {
            this.handler = handler;
        }

        @SuppressWarnings("rawtypes")
        @Override
        public Class[] getSupportedMessageTypes() {
            return new Class[] { HttpServletRequest.class, HttpServletResponse.class };
        }

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            HttpServletRequest request = (HttpServletRequest) messageInfo.getRequestMessage();
            HttpServletResponse response = (HttpServletResponse) messageInfo.getResponseMessage();

            String authorization = request.getHeader("Authorization");
            if (authorization != null && authorization.regionMatches(true, 0, "Basic ", 0, 6)) {
                String decoded = new String(Base64.decodeBase64(authorization.substring(6).trim()),
                        StandardCharsets.ISO_8859_1);
                int colon = decoded.indexOf(':');
                if (colon > 0) {
                    PasswordValidationCallback pvc = new PasswordValidationCallback(clientSubject,
                            decoded.substring(0, colon), decoded.substring(colon + 1).toCharArray());
                    try {
                        handler.handle(new Callback[] { pvc });
                    } catch (IOException | UnsupportedCallbackException e) {
                        AuthException ae = new AuthException();
                        ae.initCause(e);
                        throw ae;
                    }
                    if (pvc.getResult()) {
                        return AuthStatus.SUCCESS;
                    }
                }
            }

            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            return AuthStatus.SEND_FAILURE;
        }

        @Override
        public AuthStatus secureResponse(MessageInfo messageInfo, Subject serviceSubject) throws AuthException {
            return AuthStatus.SEND_SUCCESS;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject) throws AuthException {
            // NO-OP
        }
    }


    /*
     * Authentication module that rejects every request.
     */
    public static class TesterDenyAllServerAuthModule implements ServerAuthModule {

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy, CallbackHandler handler,
                @SuppressWarnings("rawtypes") Map options) throws AuthException {
            // NO-OP
        }

        @SuppressWarnings("rawtypes")
        @Override
        public Class[] getSupportedMessageTypes() {
            return new Class[] { HttpServletRequest.class, HttpServletResponse.class };
        }

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            HttpServletResponse response = (HttpServletResponse) messageInfo.getResponseMessage();
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            return AuthStatus.SEND_FAILURE;
        }

        @Override
        public AuthStatus secureResponse(MessageInfo messageInfo, Subject serviceSubject) throws AuthException {
            return AuthStatus.SEND_SUCCESS;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject) throws AuthException {
            // NO-OP
        }
    }
}
