import type { Api } from "../types";

const STORAGE_KEY = "auditor-token";

/** `auditor dashboard` puts the token after "#", which browsers never send anywhere. */
function readToken(): string {
  const fromAddress = new URLSearchParams(location.hash.slice(1)).get("token");
  if (fromAddress) {
    // This storage belongs to one tab and is emptied when the tab closes.
    sessionStorage.setItem(STORAGE_KEY, fromAddress);
    history.replaceState(null, "", location.pathname);
  }
  return sessionStorage.getItem(STORAGE_KEY) ?? "";
}

const token = readToken();

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  let reply: Response;
  try {
    reply = await fetch(path, {
      ...options,
      headers: { ...options.headers, "X-Auditor-Token": token },
    });
  } catch {
    throw new Error("Could not reach the dashboard server. Is `auditor dashboard` still running?");
  }
  const body = await reply.json();
  if (!reply.ok) throw new Error(body.error);
  return body;
}

export const api: Api = {
  isDemo: false,
  load: () => request("/api/dashboard"),
  approve: (findingId) =>
    request("/api/approve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ findingId }),
    }),
};
