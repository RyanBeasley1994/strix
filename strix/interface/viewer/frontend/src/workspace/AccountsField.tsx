import { Button, Field, TextInput } from "./ui";

/** Test credentials handed to the agent for authenticated and access-control
 * testing. A session token (obtained by logging in yourself, outside the model)
 * is preferred so the agent never sees the raw password. They ride in the scan's
 * instruction to the agent only, never the scan record, audit log or report, and
 * the agent is told not to reproduce them in its output. */
export interface TestAccount {
  label: string;
  notes: string;
  sessionToken: string;
  loginUrl: string;
  username: string;
  secret: string;
}

const EMPTY: TestAccount = {
  label: "",
  notes: "",
  sessionToken: "",
  loginUrl: "",
  username: "",
  secret: "",
};

/** Only the accounts with something usable, or undefined when there are none,
 * so an empty editor adds nothing to the request body. */
export function accountsPayload(accounts: TestAccount[]): TestAccount[] | undefined {
  const used = accounts.filter(
    (a) => a.sessionToken.trim() || a.username.trim() || a.secret.trim() || a.notes.trim()
  );
  return used.length ? used : undefined;
}

export function AccountsField({
  accounts,
  onChange,
}: {
  accounts: TestAccount[];
  onChange: (next: TestAccount[]) => void;
}) {
  const set = (i: number, patch: Partial<TestAccount>) =>
    onChange(accounts.map((a, j) => (j === i ? { ...a, ...patch } : a)));
  const add = () =>
    onChange([...accounts, { ...EMPTY, label: String.fromCharCode(65 + accounts.length) }]);
  const remove = (i: number) => onChange(accounts.filter((_, j) => j !== i));

  return (
    <Field
      label="Test accounts (optional)"
      hint="Give two accounts to test access control, e.g. can account B reach account A's data? Best practice: log in yourself and paste a session cookie or token, so the password never reaches the agent. Credentials never go to the report or audit log."
    >
      <div className="space-y-3">
        {accounts.map((a, i) => (
          <div key={i} className="space-y-2 rounded-lg border border-line p-3">
            <div className="flex items-center gap-2">
              <span className="text-xs font-medium text-muted">
                Account {a.label || String.fromCharCode(65 + i)}
              </span>
              <button
                type="button"
                className="ml-auto text-xs text-faint hover:text-ink"
                onClick={() => remove(i)}
              >
                Remove
              </button>
            </div>
            <TextInput
              value={a.notes}
              onChange={(e) => set(i, { notes: e.target.value })}
              placeholder="role / notes (e.g. standard user, or admin)"
            />
            <TextInput
              type="password"
              value={a.sessionToken}
              onChange={(e) => set(i, { sessionToken: e.target.value })}
              placeholder="session cookie or bearer token (preferred)"
            />
            <details className="text-xs text-faint">
              <summary className="cursor-pointer hover:text-ink">
                or let the agent log in (password goes to the agent)
              </summary>
              <div className="mt-2 space-y-2">
                <TextInput
                  value={a.loginUrl}
                  onChange={(e) => set(i, { loginUrl: e.target.value })}
                  placeholder="login URL"
                />
                <div className="grid gap-2 sm:grid-cols-2">
                  <TextInput
                    value={a.username}
                    onChange={(e) => set(i, { username: e.target.value })}
                    placeholder="username / email"
                  />
                  <TextInput
                    type="password"
                    value={a.secret}
                    onChange={(e) => set(i, { secret: e.target.value })}
                    placeholder="password"
                  />
                </div>
              </div>
            </details>
          </div>
        ))}
        <Button onClick={add}>
          {accounts.length ? "Add another account" : "Add a test account"}
        </Button>
      </div>
    </Field>
  );
}
