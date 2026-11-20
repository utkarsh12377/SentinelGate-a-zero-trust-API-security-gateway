import { useEffect, useState } from "react";
import { logout, refreshSession } from "./api/client";
import type { User } from "./api/types";
import { Dashboard } from "./components/Dashboard";
import { Login } from "./components/Login";

type State = { kind: "loading" } | { kind: "anonymous" } | { kind: "signed-in"; user: User };

export function App() {
  const [state, setState] = useState<State>({ kind: "loading" });

  useEffect(() => {
    // A reload restores the session from the HttpOnly refresh cookie + the stored key.
    refreshSession()
      .then((user) => setState(user ? { kind: "signed-in", user } : { kind: "anonymous" }))
      .catch(() => setState({ kind: "anonymous" }));
  }, []);

  const signOut = async () => {
    await logout().catch(() => undefined);
    setState({ kind: "anonymous" });
  };

  if (state.kind === "loading") {
    return <main className="centered muted">Connecting…</main>;
  }
  if (state.kind === "anonymous") {
    return <Login onSignedIn={(user) => setState({ kind: "signed-in", user })} />;
  }
  if (state.user.role !== "admin") {
    return (
      <main className="centered">
        <div className="card narrow">
          <h1>Admins only</h1>
          <p className="muted">
            Signed in as <strong>{state.user.username}</strong>. The attack monitor is
            available to administrators who signed in with two-factor authentication.
          </p>
          <button onClick={signOut}>Sign out</button>
        </div>
      </main>
    );
  }
  return <Dashboard user={state.user} onSignOut={signOut} />;
}
