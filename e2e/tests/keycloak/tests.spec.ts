import { test, expect, Page, Response } from "@playwright/test";
import * as dockerCompose from "docker-compose";
import { configureTraefik } from "../../utils";
import fs from "fs";
import http from "http";
import path from "path";

//-----------------------------------------------------------------------------
// Test Setup
//-----------------------------------------------------------------------------

test.use({
  ignoreHTTPSErrors: true
});

test.beforeAll("Starting traefik", async () => {
  test.setTimeout(300000);

  process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0";

  await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
    whoami-secure:
      entryPoints: ["websecure"]
      tls: {}
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
`);

  await dockerCompose.upAll({
    cwd: __dirname,
    log: true
  });

  // Wait some time for keycloak to start
  for(let i = 0; i < 300; i++) {
    console.log("Waiting for Keycloak...");
    
    await new Promise(r => setTimeout(r, 1000));

    try {
      const response = await fetch("https://localhost:9000/health/ready", {
        method: "HEAD"
      });

      if (response.status === 200)
        return;
    }
    catch {}
  }

  throw new Error("Timeout occurred while waiting for Keycloak to start.");
});

test.afterEach("Traefik logs on test failure", async ({}, testInfo) => {
  if (testInfo.status !== testInfo.expectedStatus) {
    console.log(`${testInfo.title} failed, here are Traefik logs:`);
    console.log(await dockerCompose.logs("traefik", { cwd: __dirname }));
    console.log(await dockerCompose.logs("keycloak", { cwd: __dirname }));
  }
});

test.afterAll("Stopping traefik", async () => {
  await dockerCompose.downAll({
    cwd: __dirname,
    log: true
  });
});

//-----------------------------------------------------------------------------
// Tests
//-----------------------------------------------------------------------------

test("login http", async ({ page }) => {
  await expectGotoOkay(page, "http://localhost:9080");

  const response = await login(page, "admin", "admin", "http://localhost:9080");

  expect(response.status()).toBe(200);
});

test("login https", async ({ page }) => {
  await expectGotoOkay(page, "https://localhost:9443");

  const response = await login(page, "admin", "admin", "https://localhost:9443");

  expect(response.status()).toBe(200);
});

test("logout", async ({ page }) => {
  await expectGotoOkay(page, "http://localhost:9080");

  const response = await login(page, "admin", "admin", "http://localhost:9080");

  expect(response.status()).toBe(200);

  const logoutResponse = await page.goto("http://localhost:9080/logout");

  // After logout we should be at the login page again
  expect(logoutResponse?.url()).toMatch(/http:\/\/localhost:8000\/realms\/master\/protocol\/openid-connect\/auth.*/);
});

test("test two services is seamless", async ({ page }) => {
  await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          Headers:
            - Name: "Authorization"
              Value: "{{\`Bearer: {{ .accessToken }}\`}}"
            - Name: "X-Static-Header"
              Value: "42"

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "Host(\`localhost\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
    other:
      entryPoints: ["web"]
      rule: "Host(\`localhost\`) && Path(\`/other\`)"
      service: noop@internal  # serves 418 I'm A Teapot
      middlewares: ["oidc-auth@file"]

`);

  await expectGotoOkay(page, "http://localhost:9080/");

  const response = await login(page, "admin", "admin", "http://localhost:9080");

  expect(response.status()).toBe(200);

  const otherSvcResp = await page.goto("http://localhost:9080/other");
  expect(otherSvcResp!.status()).toBe(418);
  expect(otherSvcResp!.request().redirectedFrom()).toBeNull();
});


test("test headers", async ({ page }) => {
  await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          Headers:
            - Name: "Authorization"
              Value: "{{\`Bearer: {{ .accessToken }}\`}}"
            - Name: "X-Static-Header"
              Value: "42"

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
`);

  await expectGotoOkay(page, "http://localhost:9080");

  const response = await login(page, "admin", "admin", "http://localhost:9080");

  expect(response.status()).toBe(200);

  const authHeaderExists = await page.getByText("Authorization: Bearer: ey").isVisible();
  expect(authHeaderExists).toBeTruthy();

  const staticHeaderExists = await page.getByText("X-Static-Header: 42").isVisible();
  expect(staticHeaderExists).toBeTruthy();

  // Authorization cookie should not be present in the rendered contents
  const pageText = await page.innerText("html");
  expect(pageText).not.toMatch(/Cookie:\s*(?:^|\s|;)\s*Authorization\s*=\s*[^;\r\n]+/);
});

test("test authorization", async ({ page }) => {
  await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          Authorization:
            AssertClaims:
              - Name: email
                AnyOf: ["admin", "alice@example.com"]

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
`);

  await expectGotoOkay(page, "http://localhost:9080");

  const response = await login(page, "alice@example.com", "alice123", "http://localhost:9080");

  expect(response.status()).toBe(200);
});

test("test authorization failing", async ({ page }) => {
  await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          Authorization:
            AssertClaims:
              - Name: email
                AnyOf: ["admin", "alice@example.com"]

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
`);

  await expectGotoOkay(page, "http://localhost:9080");

  const response = await login(page, "bob@example.com", "bob123", "http://localhost:9080/oidc/callback**");

  expect(response.status()).toBe(403);

  expect(await response.text()).toContain("It seems like your account is not allowed to access this resource.");
});

test("login at provider via self signed certificate from file", async ({ page }) => {
  await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTPS}"
            CABundleFile: "/certificates/bundle/ca_bundle.pem"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
    whoami-secure:
      entryPoints: ["websecure"]
      tls: {}
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
`);

  await expectGotoOkay(page, "https://localhost:9443");

  const response = await login(page, "admin", "admin", "https://localhost:9443");

  expect(response.status()).toBe(200);
});

test("login at provider via self signed inline certificate", async ({ page }) => {
  const certBundle = fs.readFileSync(path.join(__dirname, "./certificates/bundle/ca_bundle.pem"));
  const base64CertBundle = certBundle.toString("base64");

  await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTPS}"
            CABundle: "base64:${base64CertBundle}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
    whoami-secure:
      entryPoints: ["websecure"]
      tls: {}
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
`);

  await expectGotoOkay(page, "https://localhost:9443");

  const response = await login(page, "admin", "admin", "https://localhost:9443");

  expect(response.status()).toBe(200);
});

test("access app with bypass rule", async ({ page }) => {
  await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          LoginUri: "/login"
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          BypassAuthenticationRule: "Header(\`MY-HEADER\`, \`123\`)"

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
`);

  // The first test should bypass authentication and directly return the whoami page.
  await page.route("http://localhost:9080/**/*", route => {
    const headers = route.request().headers();
    headers["MY-HEADER"] = "123";

    route.continue({ headers });
  });
  
  await page.goto("http://localhost:9080/test1");

  await expect(page.getByText(/My-Header: 123/i)).toBeVisible();

  // The second test: authenticated user should not have authentication headers set
  await expectGotoOkay(page, "http://localhost:9080/login");
  await login(page, "admin", "admin", "http://localhost:9080");

  const authHeaderExists = await page.locator(`text=Authorization: Bearer: ey`).isVisible();
  expect(authHeaderExists).toBeFalsy();

  await page.goto("http://localhost:9080/logout");

  // The third test should return a redirect to the IDP, because the header doesn't match.
  await page.route("http://localhost:9080/**/*", route => {
    const headers = route.request().headers();
    headers["MY-HEADER"] = "456";

    route.continue({ headers });
  });

  const response = await page.goto("http://localhost:9080/test2");

  expect(response?.url()).toMatch(/http:\/\/localhost:8000\/realms\/master\/protocol\/openid-connect\/auth.*/);
});

test("access app with bypass rule and unauthenticated forward", async ({ page }) => {
  await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          BypassAuthenticationRule: "Path(\`/test1\`)"
          UnauthorizedBehavior: Forward
          LoginUri: "/login"
          Headers:
            - Name: "Authorization"
              Value: "{{\`Bearer: {{ .accessToken }}\`}}"
              IncludeWhen: "Public"

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
`);

  // The first test: unauthenticated request should pass through directly to the whoami page.
  const unauthResponse = await page.goto("http://localhost:9080/test1");

  // Unauthenticated request passes through with a 200 response and no Authorization header attached.
  expect(unauthResponse?.status()).toBe(200);
  const unauthAuthHeaderExists = await page.locator(`text=Authorization: Bearer: ey`).isVisible();
  expect(unauthAuthHeaderExists).toBeFalsy();

  // The second test: authenticated user should pass through with the Authorization header set.
  await expectGotoOkay(page, "http://localhost:9080/login");
  await login(page, "admin", "admin", "http://localhost:9080");

  const authHeaderExists = await page.locator(`text=Authorization: Bearer: ey`).isVisible();
  expect(authHeaderExists).toBeTruthy();
});

test("bypass rule with path matcher does not match non-canonical paths", async () => {
  await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          BypassAuthenticationRule: "PathPrefix(\`/public/\`)"

  routers:
    whoami-unsanitized:
      entryPoints: ["web-unsanitized"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
`);

  // Browsers and Playwright normalize "../" and "%2e%2e" in URLs, so send raw requests instead.
  // The web-unsanitized entrypoint has sanitizePath=false, so these paths reach the plugin as-is.

  // Control: a canonical public path is still forwarded without authentication.
  const publicResponse = await rawGet(9081, "/public/index.html");
  expect(publicResponse.status).toBe(200);
  expect(publicResponse.body).toContain("GET /public/index.html");

  // Control: a protected path requires authentication.
  expect((await rawGet(9081, "/admin/secret.txt")).status).toBe(401);

  // Paths an upstream may resolve to /admin/secret.txt must not be treated as public.
  // Note: If the plugin wrongly bypasses authentication, whoami answers with 200 or with a 307
  // redirect to the cleaned path (Go's ServeMux), so anything other than 401 means a bypass.
  const traversalPaths = [
    "/public/../admin/secret.txt",
    "/public/%2e%2e/admin/secret.txt",
    "/public/..;/admin/secret.txt",
    "/public/..%3b/admin/secret.txt",
    "/public%2f..%2fadmin/secret.txt",
  ];

  for (const traversalPath of traversalPaths) {
    const response = await rawGet(9081, traversalPath);

    expect(response.status, `expected ${traversalPath} to require authentication`).toBe(401);
    expect(response.body).not.toContain("GET /");
  }
});

test("external authentication", async ({ page }) => {
  await configureTraefik(`
    http:
      services:
        whoami:
          loadBalancer:
            servers:
              - url: http://whoami:80
    
      middlewares:
        oidc-auth:
          plugin:
            traefik-oidc-auth:
              LogLevel: DEBUG
              Provider:
                Url: "\${PROVIDER_URL_HTTP}"
                ClientId: "\${CLIENT_ID}"
                ClientSecret: "\${CLIENT_SECRET}"
                UsePkce: false
              AuthorizationHeader:
                Name: "CustomAuth"
              AuthorizationCookie:
                Name: "CustomAuth"
              UnauthorizedBehavior: "Unauthorized"
    
      routers:
        whoami:
          entryPoints: ["web"]
          rule: "HostRegexp(\`.+\`)"
          service: whoami
          middlewares: ["oidc-auth@file"]
  `);

  const token = await loginAndGetToken(page, "admin", "admin");

  const response1 = await fetch("http://localhost:9080", {
    method: "GET"
  });

  expect(response1.status).toBe(401);

  const response2 = await fetch("http://localhost:9080", {
    method: "GET",
    "headers": {
      CustomAuth: token
    }
  });

  expect(response2.status).toBe(200);

  const response3 = await fetch("http://localhost:9080", {
    method: "GET",
    "headers": {
      CustomAuth: "wrong value"
    }
  });

  expect(response3.status).toBe(401);

  const response4 = await fetch("http://localhost:9080", {
    method: "GET",
    "headers": {
      Cookie: `CustomAuth=${token}`
    }
  });

  expect(response4.status).toBe(200);

  const response5 = await fetch("http://localhost:9080", {
    method: "GET",
    "headers": {
      Cookie: `CustomAuth=wrong-value`
    }
  });

  expect(response5.status).toBe(401);
});

test("external authentication with authorization rules", async ({ page }) => {
  await configureTraefik(`
    http:
      services:
        whoami:
          loadBalancer:
            servers:
              - url: http://whoami:80
    
      middlewares:
        oidc-auth:
          plugin:
            traefik-oidc-auth:
              LogLevel: DEBUG
              Provider:
                Url: "\${PROVIDER_URL_HTTP}"
                ClientId: "\${CLIENT_ID}"
                ClientSecret: "\${CLIENT_SECRET}"
                UsePkce: false
              AuthorizationHeader:
                Name: "CustomAuth"
              UnauthorizedBehavior: "Unauthorized"
              Authorization:
                AssertClaims:
                  - Name: preferred_username
                    AnyOf: ["admin", "alice"]
    
      routers:
        whoami:
          entryPoints: ["web"]
          rule: "HostRegexp(\`.+\`)"
          service: whoami
          middlewares: ["oidc-auth@file"]
  `);

  const aliceToken = await loginAndGetToken(page, "alice@example.com", "alice123");

  const response1 = await fetch("http://localhost:9080", {
    method: "GET",
    "headers": {
      CustomAuth: aliceToken
    }
  });

  // Alice should be authorized, based on AssertClaims
  expect(response1.status).toBe(200);

  const bobToken = await loginAndGetToken(page, "bob@example.com", "bob123");

  const response2 = await fetch("http://localhost:9080", {
    method: "GET",
    "headers": {
      CustomAuth: bobToken
    }
  });

  // but bob should not be authorized
  expect(response2.status).toBe(403);
});

test("test authorization custom error page", async ({ page }) => {
  await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          Authorization:
            AssertClaims:
              - Name: email
                AnyOf: ["admin", "alice@example.com"]
          ErrorPages:
            Unauthorized:
              FilePath: "/data/customUnauthorizedPage.html"

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
`);

  await expectGotoOkay(page, "http://localhost:9080");

  const response = await login(page, "bob@example.com", "bob123", "http://localhost:9080/oidc/callback**");

  expect(response.status()).toBe(403);

  expect(await response.text()).toContain("CUSTOM ERROR PAGE");
});

test("test authorization error redirect", async ({ page }) => {
  await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          Authorization:
            AssertClaims:
              - Name: email
                AnyOf: ["admin", "alice@example.com"]
          ErrorPages:
            Unauthorized:
              RedirectTo: "https://httpbin.org/unauthorized"

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
`);

  await expectGotoOkay(page, "http://localhost:9080");

  const response = await login(page, "bob@example.com", "bob123", "http://localhost:9080/oidc/callback**");

  expect(response.status()).toBe(302);
  expect(await response.headerValue("Location")).toBe("https://httpbin.org/unauthorized");
});

test("test CheckOnEveryRequest", async ({ page }) => {
   await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          Authorization:
            AssertClaims:
              - Name: email
                AnyOf: ["bob@example.com", "alice@example.com"]
            CheckOnEveryRequest: true
    auth-bob:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          Authorization:
            AssertClaims:
              - Name: email
                AnyOf: ["bob@example.com"]
            CheckOnEveryRequest: true

    auth-alice:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          Authorization:
            AssertClaims:
              - Name: email
                AnyOf: ["alice@example.com"]
            CheckOnEveryRequest: true

  routers:
    oidc-callback:
      entryPoints: ["web"]
      rule: "PathPrefix(\`/oidc/callback\`)"
      service: noop@internal
      middlewares: ["auth"]

    whoami-bob:
      entryPoints: ["web"]
      rule: "PathPrefix(\`/bob\`)"
      service: whoami
      middlewares: ["auth-bob"]

    whoami-alice:
      entryPoints: ["web"]
      rule: "PathPrefix(\`/alice\`)"
      middlewares: ["auth-alice"]
      service: whoami
`);
  await expectGotoOkay(page, "http://localhost:9080/alice");

  const response = await login(page, "alice@example.com", "alice123", "http://localhost:9080/alice");
  expect(response.status()).toBe(200);

  await expectGotoOkay(page, "http://localhost:9080/alice");

  const respBob = await page.goto("http://localhost:9080/bob");
  expect(respBob?.status()).toBe(403);

});

test("test UnauthorizedBehavior Challenge does not cause a redirect loop", async ({ page }) => {
   await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          Authorization:
            AssertClaims:
              - Name: email
                AnyOf: ["bob@example.com", "alice@example.com"]
            CheckOnEveryRequest: true
    auth-bob:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          UnauthorizedBehavior: Challenge
          Authorization:
            AssertClaims:
              - Name: email
                AnyOf: ["bob@example.com"]
            CheckOnEveryRequest: true

    auth-alice:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          Authorization:
            AssertClaims:
              - Name: email
                AnyOf: ["alice@example.com"]
            CheckOnEveryRequest: true

  routers:
    oidc-callback:
      entryPoints: ["web"]
      rule: "PathPrefix(\`/oidc/callback\`)"
      service: noop@internal
      middlewares: ["auth"]

    whoami-bob:
      entryPoints: ["web"]
      rule: "PathPrefix(\`/bob\`)"
      service: whoami
      middlewares: ["auth-bob"]

    whoami-alice:
      entryPoints: ["web"]
      rule: "PathPrefix(\`/alice\`)"
      middlewares: ["auth-alice"]
      service: whoami
`);
  await expectGotoOkay(page, "http://localhost:9080/alice");

  const response = await login(page, "alice@example.com", "alice123", "http://localhost:9080/alice");
  expect(response.status()).toBe(200);

  await expectGotoOkay(page, "http://localhost:9080/alice");

  // auth-bob has UnauthorizedBehavior: Challenge, so this bounces alice through the IDP once to
  // try to satisfy the bob-only claim requirement. Since /oidc/callback is handled by the more
  // permissive "auth" middleware, that redirect "succeeds" and lands back on /bob, which would
  // previously redirect again indefinitely (ERR_TOO_MANY_REDIRECTS) instead of eventually
  // returning 403 once the session's ChallengeAttempted marker is set.
  const respBob = await page.goto("http://localhost:9080/bob");
  expect(respBob?.status()).toBe(403);

});

test("test UnauthorizedBehavior Challenge succeeds after switching accounts", async ({ page }) => {
   await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          UnauthorizedBehavior: Challenge
          AuthorizationParams:
            prompt: login
          Authorization:
            AssertClaims:
              - Name: email
                AnyOf: ["alice@example.com"]
            CheckOnEveryRequest: true

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["auth@file"]
`);

  await expectGotoOkay(page, "http://localhost:9080/");

  // Log in as bob first, who doesn't satisfy the alice-only claim requirement. AuthorizationParams
  // forces prompt=login on every authorization request, so the challenge redirect doesn't silently
  // reuse bob's SSO session.
  await page.locator("#username").fill("bob@example.com");
  await page.locator("#password").fill("bob123");
  await page.locator('#kc-login').click();

  // Because bob still has an active Keycloak SSO session, prompt=login shows a "continue as bob"
  // confirmation screen (with a read-only kc-attempted-username field) rather than a blank form.
  // Click "Restart login" to get a full form and switch accounts.
  await page.locator("#reset-login").click();

  // Now on a fresh login form - switch to alice, who does satisfy the claim requirement. This
  // should land back on the originally requested page, authorized.
  const response = await login(page, "alice@example.com", "alice123", "http://localhost:9080/");

  expect(response.status()).toBe(200);
});

test("test UnauthorizedBehavior Challenge returns to the originally requested path", async ({ page }) => {
   await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
          UnauthorizedBehavior: Challenge
          AuthorizationParams:
            prompt: login
          Authorization:
            AssertClaims:
              - Name: email
                AnyOf: ["alice@example.com"]
            CheckOnEveryRequest: true

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["auth@file"]
`);

  // Unlike the sibling test which targets the site root, use a non-root path so we can assert the
  // challenge round-trip returns the user to their *original* destination and not just any 200 page.
  // The re-challenge is triggered from within the callback handler, whose request URI is the
  // /oidc/callback URL - if that URI leaked into the redirect target, we'd loop back through the
  // callback (with a spent code) instead of landing on /some/deep/path.
  await expectGotoOkay(page, "http://localhost:9080/some/deep/path");

  // Log in as bob first, who doesn't satisfy the alice-only claim requirement. prompt=login makes
  // the challenge redirect show a "continue as bob" screen rather than silently reusing his session.
  await page.locator("#username").fill("bob@example.com");
  await page.locator("#password").fill("bob123");
  await page.locator('#kc-login').click();

  // Click "Restart login" to get a fresh form and switch accounts.
  await page.locator("#reset-login").click();

  // Switch to alice, who satisfies the claim requirement, and confirm we land back on the original path.
  const response = await login(page, "alice@example.com", "alice123", "http://localhost:9080/some/deep/path");

  expect(response.status()).toBe(200);
  expect(new URL(response.url()).pathname).toBe("/some/deep/path");
});

for (const usePkce of [false, true]) {
  test(`test callback state is bound to the initiating browser (UsePkce: ${usePkce})`, async ({ page, browser }) => {
    await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: ${usePkce}

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["auth@file"]
`);

    // The attacker starts a login in their own browser and authenticates at the IdP. Playwright can't
    // intercept the IdP's redirect to the callback, so we answer the login POST ourselves and keep only
    // the Location header. This way the authorization code stays unused.
    let capturedCallbackUrl: string | undefined;

    await page.route(/\/login-actions\/authenticate/, async route => {
      if (route.request().method() !== "POST")
        return route.continue();

      const response = await route.fetch({ maxRedirects: 0 });
      capturedCallbackUrl = response.headers()["location"];

      await route.fulfill({ status: 200, contentType: "text/html", body: "" });
    });

    await expectGotoOkay(page, "http://localhost:9080/");

    await page.getByRole("textbox", { name: "Username or email" }).fill("bob@example.com");
    await page.getByRole("textbox", { name: "Password" }).fill("bob123");
    await page.getByRole("button", { name: "Sign In" }).click();

    await expect.poll(() => capturedCallbackUrl).toBeDefined();

    // The victim is a separate browser context (no shared cookies) that opens the attacker's callback URL.
    const victimContext = await browser.newContext({ ignoreHTTPSErrors: true });

    try {
      const victimPage = await victimContext.newPage();
      const response = await victimPage.goto(capturedCallbackUrl!);

      // This browser never started the login flow, so the attacker's code must not be used. Instead the
      // callback restarts the login, which leaves the victim at the identity provider's login form.
      let callbackRequest = response!.request();
      while (callbackRequest.redirectedFrom())
        callbackRequest = callbackRequest.redirectedFrom()!;

      expect(callbackRequest.url()).toBe(capturedCallbackUrl);
      expect((await callbackRequest.response())?.status()).toBe(302);
      await expect(victimPage.getByRole("textbox", { name: "Username or email" })).toBeVisible();

      const cookies = await victimContext.cookies();
      expect(cookies.filter(c => c.name.startsWith("TraefikOidcAuth.Session"))).toHaveLength(0);
    }
    finally {
      await victimContext.close();
    }
  });
}

// Issue #306: an absolute CallbackUri on a dedicated auth host, protecting apps on sibling hosts which share the
// session cookie through SessionCookie.Domain. Chromium resolves every *.localhost host to the loopback address.
test("test login with an absolute callback uri on another host returns to the app", async ({ page }) => {
  await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          CallbackUri: "http://auth.example.localhost:9080/oidc/callback"
          SessionCookie:
            Domain: ".example.localhost"
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false

  routers:
    auth:
      entryPoints: ["web"]
      rule: "Host(\`auth.example.localhost\`)"
      service: noop@internal
      middlewares: ["oidc-auth@file"]
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
`);

  await expectGotoOkay(page, "http://app.example.localhost:9080/page?q=kit");

  const response = await login(page, "admin", "admin", "http://auth.example.localhost:9080/oidc/callback**");

  expect(response.status()).toBe(302);
  expect(response.headers()["location"]).toBe("http://app.example.localhost:9080/page?q=kit");

  await expect(page).toHaveURL("http://app.example.localhost:9080/page?q=kit");
  await expect(page.locator("body")).toContainText("Host: app.example.localhost:9080");
});

// Both ways a callback restarts the login carry the redirect url of the state over into the new one.
const restartingCallbacks = [
  { name: "authentication_expired", query: "error=temporarily_unavailable&error_description=authentication_expired" },
  { name: "browser binding mismatch", query: "code=unused" },
];

for (const callback of restartingCallbacks) {
  test(`test callback does not redirect to a spoofed X-Forwarded-Host (${callback.name})`, async ({ page, browser }) => {
    // Traefik only keeps a client's X-Forwarded-Host when it comes from forwardedHeaders.trustedIPs, eg. a load
    // balancer which passes it on unchanged. The headers middleware stands in for that on the /spoofed router.
    await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false
    spoof-forwarded-host:
      headers:
        customRequestHeaders:
          X-Forwarded-Host: "evil.example.com"

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(\`.+\`)"
      service: whoami
      middlewares: ["auth@file"]
    whoami-spoofed:
      entryPoints: ["web"]
      rule: "PathPrefix(\`/spoofed\`)"
      service: whoami
      middlewares: ["spoof-forwarded-host@file", "auth@file"]
`);

    // The attacker starts a login with the forged host. They only need the state from the redirect to the identity
    // provider, which points to their host.
    const loginResponse = await page.request.get("http://localhost:9080/spoofed/", {
      headers: { Accept: "text/html" },
      maxRedirects: 0
    });

    expect(loginResponse.status()).toBe(302);
    const authorizeUrl = new URL(loginResponse.headers()["location"]);
    expect(authorizeUrl.searchParams.get("redirect_uri")).toBe("http://evil.example.com/oidc/callback");
    const state = authorizeUrl.searchParams.get("state")!;

    const victimContext = await browser.newContext({ ignoreHTTPSErrors: true });

    try {
      // The victim opens a callback url with that state. Their own request carries no forged host, and the
      // callback restarts the login at the identity provider.
      const victimPage = await victimContext.newPage();
      await expectGotoOkay(victimPage, `http://localhost:9080/oidc/callback?state=${encodeURIComponent(state)}&${callback.query}`);

      const callbackResponsePromise = victimPage.waitForResponse(r => r.url().startsWith("http://localhost:9080/oidc/callback"));

      await victimPage.getByRole("textbox", { name: "Username or email" }).fill("admin");
      await victimPage.getByRole("textbox", { name: "Password" }).fill("admin");
      await victimPage.getByRole("button", { name: "Sign In" }).click();

      // After logging in, the callback must send the victim to this host instead of the attacker's.
      const callbackResponse = await callbackResponsePromise;
      expect(callbackResponse.status()).toBe(302);
      expect(callbackResponse.headers()["location"]).toBe("http://localhost:9080/");
      await expect(victimPage).toHaveURL("http://localhost:9080/");
    }
    finally {
      await victimContext.close();
    }
  });
}

// Issue #314: with rotating refresh tokens and reuse protection (Kanidm revokes the
// whole session on reuse; Keycloak rejects the old token with invalid_grant), many
// parallel requests on an expired access token must only refresh once and keep the
// session alive.
test("concurrent requests refresh an expired token only once with refresh token rotation", async ({ browser }) => {
  test.setTimeout(120000);

  await configureTraefik(`
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        traefik-oidc-auth:
          LogLevel: DEBUG
          TokenValidation: "AccessToken"
          Provider:
            Url: "\${PROVIDER_URL_HTTP}"
            ClientId: "\${CLIENT_ID}"
            ClientSecret: "\${CLIENT_SECRET}"
            UsePkce: false

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "Host(\`localhost\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
`);

  // Enable Keycloak refresh-token rotation + reuse revocation for the realm.
  const adminTokenRes = await fetch("http://localhost:8000/realms/master/protocol/openid-connect/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "password",
      client_id: "admin-cli",
      username: "admin",
      password: "admin"
    })
  });
  const adminToken = (await adminTokenRes.json()).access_token as string;
  const adminHeaders = { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" };
  const realmUrl = "http://localhost:8000/admin/realms/master";
  const origRealm = await (await fetch(realmUrl, { headers: adminHeaders })).json();

  const context = await browser.newContext({ ignoreHTTPSErrors: true });

  const doRawGet = (cookieHeader: string): Promise<{ status: number; setCookies: string[] }> =>
    new Promise((resolve, reject) => {
      const req = http.request({
        host: "localhost",
        port: 9080,
        path: "/",
        method: "GET",
        headers: { Cookie: cookieHeader }
      }, res => {
        res.resume();
        res.on("end", () => resolve({
          status: res.statusCode ?? 0,
          setCookies: (res.headers["set-cookie"] as string[]) ?? []
        }));
      });
      req.on("error", reject);
      req.end();
    });

  try {
    const realmWithRotation = { ...origRealm, revokeRefreshToken: true, refreshTokenMaxReuse: 0, accessTokenLifespan: 4 };
    const putRes = await fetch(realmUrl, { method: "PUT", headers: adminHeaders, body: JSON.stringify(realmWithRotation) });
    expect(putRes.status).toBe(204);

    const page = await context.newPage();
    await expectGotoOkay(page, "http://localhost:9080");
    const loginResponse = await login(page, "admin", "admin", "http://localhost:9080");
    expect(loginResponse.status()).toBe(200);

    // Wait until the 4s access token has expired so every request with the old
    // cookie independently decides it must refresh.
    await new Promise(r => setTimeout(r, 5000));

    const jar = new Map<string, string>();
    for (const c of await context.cookies("http://localhost:9080")) {
      if (c.name.startsWith("TraefikOidcAuth")) jar.set(c.name, c.value);
    }
    const initialCookieHeader = Array.from(jar.entries()).map(([k, v]) => `${k}=${v}`).join("; ");
    expect(jar.size).toBeGreaterThan(0);

    // 24 parallel requests carrying the same old session cookie, plus 4 stragglers
    // still carrying it shortly after the first wave finishes.
    const parallel = await Promise.all(Array.from({ length: 24 }, () => doRawGet(initialCookieHeader)));
    await new Promise(r => setTimeout(r, 100));
    const stragglers = await Promise.all(Array.from({ length: 4 }, () => doRawGet(initialCookieHeader)));
    const all = [...parallel, ...stragglers];

    for (const r of all) {
      expect(r.status).toBe(200);
      for (const sc of r.setCookies) {
        if (sc.startsWith("TraefikOidcAuth.") || sc.startsWith("TraefikOidcAuth=")) {
          expect(sc.toLowerCase()).not.toContain("max-age=0");
        }
      }
    }

    // Apply Set-Cookie headers like a browser cookie jar and confirm the session
    // still works afterwards (no SSO session revocation at the IdP either).
    for (const r of all) {
      for (const sc of r.setCookies) {
        const first = sc.split(";")[0];
        const eq = first.indexOf("=");
        const name = first.slice(0, eq).trim();
        const value = first.slice(eq + 1).trim();
        if (name.startsWith("TraefikOidcAuth")) {
          if (!value || sc.toLowerCase().includes("max-age=0")) jar.delete(name);
          else jar.set(name, value);
        }
      }
    }
    const finalCookieHeader = Array.from(jar.entries()).map(([k, v]) => `${k}=${v}`).join("; ");
    const after = await doRawGet(finalCookieHeader);
    expect(after.status).toBe(200);
  }
  finally {
    await fetch(realmUrl, { method: "PUT", headers: adminHeaders, body: JSON.stringify(origRealm) });
    await context.close();
  }
});

//-----------------------------------------------------------------------------
// Helper functions
//-----------------------------------------------------------------------------

function rawGet(port: number, rawPath: string): Promise<{ status: number, body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "localhost", port, path: rawPath, method: "GET" }, res => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", chunk => body += chunk);
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

async function login(page: Page, username: string, password: string, waitForUrl: string): Promise<Response> {
  await page.getByRole("textbox", { name: 'Username or email' }).fill(username);
  await page.getByRole("textbox", { name: "Password" }).fill(password);

  const responsePromise = page.waitForResponse(waitForUrl);

  await page.getByRole("button", { name: "Sign In" }).click();

  const response = await responsePromise;

  return response;
}

async function expectGotoOkay(page: Page, url: string) {
  const response = await page.goto(url); // follows redirects
  expect(response?.status()).toBe(200);
}

async function loginAndGetToken(page: Page, username: string, password: string): Promise<string> {
  const tokenResponse = await fetch("http://localhost:8000/realms/master/protocol/openid-connect/token", {
    method: "POST",
    headers:{
      "Content-Type": "application/x-www-form-urlencoded"
    },    
    body: new URLSearchParams({
        "grant_type": "password",
        "username": username,
        "password": password,
        "client_id": "traefik",
        "client_secret": "LQslcjK8ZeRrrhW7jKaFUUous9W5QvCr",
        "scope": "openid profile email"
    })
  });

  const tokens = await tokenResponse.json();

  console.log("Using token:", tokens.id_token);

  return tokens.id_token;
}
