import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { GET } from "./route";
import { config } from "../../../lib/config";

function request(path: string, cookie?: string) {
  return new NextRequest(`https://login.example.com${path}`, { headers: cookie ? { cookie } : {} });
}

afterEach(() => vi.unstubAllGlobals());

describe("GET /saml/signout (the page Google sends people to after they sign out of Google)", () => {
  it("ends the platform session behind the SSO cookie and clears the cookie", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetchMock);

    const res = await GET(request("/saml/signout", `${config.ssoCookieName}=tok-123`));

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toContain("/api/v1/logout");
    expect((init as RequestInit).headers).toMatchObject({ "X-Session-Token": "tok-123" });
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/signed-out");
    expect(res.headers.get("set-cookie")).toContain(`${config.ssoCookieName}=;`);
  });

  it("still clears the cookie and lands on the signed-out page when the auth service is unreachable", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("down")));

    const res = await GET(request("/saml/signout", `${config.ssoCookieName}=tok-123`));

    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/signed-out");
    expect(res.headers.get("set-cookie")).toContain(`${config.ssoCookieName}=;`);
  });

  it("with no SSO cookie it calls nothing and still lands on the signed-out page", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    const res = await GET(request("/saml/signout"));

    expect(fetchMock).not.toHaveBeenCalled();
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/signed-out");
  });

  it("passes the organization override on, encoded, and never redirects anywhere but its own signed-out page", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 204 })));

    const res = await GET(request("/saml/signout?tenant=ec%20onz&next=https://evil.example"));

    expect(res.headers.get("location")).toBe("/signed-out?tenant=ec%20onz");
  });
  it("with no ?tenant= it falls back to the organization this browser last signed in to, never to the default", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 204 })));

    const res = await GET(request("/saml/signout", `${config.ssoCookieName}=tok-123; iam_tenant=grtjewels`));

    expect(res.headers.get("location")).toBe("/signed-out?tenant=grtjewels");
  });

  it("a tampered organization cookie is ignored", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 204 })));

    const res = await GET(request("/saml/signout", "iam_tenant=https://evil.example"));

    expect(res.headers.get("location")).toBe("/signed-out");
  });
});
