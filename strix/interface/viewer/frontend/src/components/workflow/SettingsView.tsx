import { useEffect, useState } from "react";
import { Sections } from "@/workspace/ui";
import { Settings as SettingsIcon } from "lucide-react";
import {
  fetchBranding,
  fetchModelConfig,
  saveBranding,
  saveModelConfig,
  type Branding,
  type ModelConfig,
} from "@/data/serverSource";
import { Card, ErrorNote, Field, PrimaryButton, SectionTitle, Select, TextInput, parseNum } from "./common";

export function SettingsView({ onBrandingSaved }: { onBrandingSaved?: () => void } = {}) {
  const [active, setActive] = useState(0);
  return (
    <div className="space-y-6">
      <div className="flex items-center gap-2">
        <SettingsIcon className="h-5 w-5 text-[#888]" aria-hidden="true" />
        <h1 className="text-2xl font-semibold text-white">Settings</h1>
      </div>
      <Sections labels={["Model", "Branding"]} active={active} onChange={setActive} />
      <div hidden={active !== 0}>
        <ModelSettings />
      </div>
      <div hidden={active !== 1}>
        <BrandingSettings onSaved={onBrandingSaved} />
      </div>
    </div>
  );
}

function ModelSettings() {
  const [config, setConfig] = useState<ModelConfig | null>(null);
  const [route, setRoute] = useState<"chatgpt" | "anthropic" | "custom">("chatgpt");
  const [model, setModel] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [inCost, setInCost] = useState("");
  const [outCost, setOutCost] = useState("");
  const [cacheCost, setCacheCost] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    fetchModelConfig()
      .then((c) => {
        setConfig(c);
        if (c.route) setRoute(c.route);
        setModel(c.model ?? "");
        setBaseUrl(c.baseUrl ?? "");
        setInCost(c.inputCostPerMtok != null ? String(c.inputCostPerMtok) : "");
        setOutCost(c.outputCostPerMtok != null ? String(c.outputCostPerMtok) : "");
        setCacheCost(c.cachedInputCostPerMtok != null ? String(c.cachedInputCostPerMtok) : "");
      })
      .catch(() => undefined);
  }, []);

  const save = async () => {
    setBusy(true);
    setError(null);
    setSaved(false);
    const body: Record<string, unknown> = { route, model };
    if (apiKey.trim()) body.apiKey = apiKey.trim();
    if (route === "custom") body.baseUrl = baseUrl.trim();
    const input = parseNum(inCost);
    const output = parseNum(outCost);
    const cached = parseNum(cacheCost);
    if (input !== undefined) body.inputCostPerMtok = input;
    if (output !== undefined) body.outputCostPerMtok = output;
    if (cached !== undefined) body.cachedInputCostPerMtok = cached;
    const res = await saveModelConfig(body);
    setBusy(false);
    if (res.ok) {
      setConfig(res.data);
      setApiKey("");
      setSaved(true);
    } else {
      setError(res.error);
    }
  };

  return (
    <Card>
      <SectionTitle sub="The AI model used to run scans. Stored on this machine only.">Model</SectionTitle>
      <div className="space-y-4">
        <Field label="Provider">
          <Select value={route} onChange={(e) => setRoute(e.target.value as typeof route)}>
            <option value="chatgpt">ChatGPT (subscription)</option>
            <option value="anthropic">Anthropic API</option>
            <option value="custom">Custom (OpenAI-compatible)</option>
          </Select>
        </Field>
        <Field label="Model" hint={route === "chatgpt" ? "Optional; defaults to gpt-5.4." : undefined}>
          <TextInput
            value={model}
            onChange={(e) => setModel(e.target.value)}
            placeholder={route === "anthropic" ? "claude-opus-5-5" : "model name"}
            className="font-mono"
          />
        </Field>
        {route !== "chatgpt" && (
          <Field
            label="API key"
            hint={config?.hasKey ? "A key is saved. Leave blank to keep it." : "Required."}
          >
            <TextInput
              type="password"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              placeholder={config?.hasKey ? "•••••••• (saved)" : "sk-…"}
              autoComplete="off"
            />
          </Field>
        )}
        {route === "custom" && (
          <Field label="Base URL">
            <TextInput
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder="https://api.example.com/v1"
              className="font-mono"
            />
          </Field>
        )}
        {route !== "chatgpt" && (
          <div className="grid grid-cols-3 gap-3">
            <Field label="$ / Mtok in" hint="Optional">
              <TextInput type="number" value={inCost} onChange={(e) => setInCost(e.target.value)} />
            </Field>
            <Field label="$ / Mtok out" hint="Optional">
              <TextInput type="number" value={outCost} onChange={(e) => setOutCost(e.target.value)} />
            </Field>
            <Field label="$ / Mtok cached" hint="Optional">
              <TextInput type="number" value={cacheCost} onChange={(e) => setCacheCost(e.target.value)} />
            </Field>
          </div>
        )}
        <ErrorNote message={error} />
        <div className="flex items-center gap-2">
          <PrimaryButton onClick={() => void save()} disabled={busy}>
            Save model
          </PrimaryButton>
          {saved && <span className="text-xs text-emerald-400">Saved.</span>}
        </div>
      </div>
    </Card>
  );
}

function BrandingSettings({ onSaved }: { onSaved?: () => void }) {
  const [branding, setBranding] = useState<Branding | null>(null);
  const [brandName, setBrandName] = useState("");
  const [preparedBy, setPreparedBy] = useState("");
  const [email, setEmail] = useState("");
  const [phone, setPhone] = useState("");
  const [password, setPassword] = useState("");
  const [logoBase64, setLogoBase64] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    fetchBranding()
      .then((b) => {
        setBranding(b);
        setBrandName(b.brandName);
        setPreparedBy(b.preparedBy);
        setEmail(b.contactEmail);
        setPhone(b.contactPhone);
      })
      .catch(() => undefined);
  }, []);

  const onLogo = (file: File | undefined) => {
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      setError("The logo must be at most 2 MB.");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => setLogoBase64(String(reader.result ?? ""));
    reader.readAsDataURL(file);
  };

  const save = async () => {
    setBusy(true);
    setError(null);
    setSaved(false);
    const body: Record<string, unknown> = {
      brandName,
      preparedBy,
      contactEmail: email,
      contactPhone: phone,
    };
    if (logoBase64) body.logoBase64 = logoBase64;
    if (password.trim()) body.protectionPassword = password.trim();
    const res = await saveBranding(body);
    setBusy(false);
    if (res.ok) {
      setBranding(res.data);
      setPassword("");
      setLogoBase64(null);
      setSaved(true);
      onSaved?.();
    } else {
      setError(res.error);
    }
  };

  return (
    <Card>
      <SectionTitle sub="The brand name and logo appear in the sidebar and browser tab, and on report covers. The protection password locks reports against editing.">
        Branding
      </SectionTitle>
      <div className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="App / company name" hint="Shown in the sidebar and tab.">

            <TextInput value={brandName} onChange={(e) => setBrandName(e.target.value)} />
          </Field>
          <Field label="Prepared by">
            <TextInput value={preparedBy} onChange={(e) => setPreparedBy(e.target.value)} />
          </Field>
          <Field label="Contact email">
            <TextInput value={email} onChange={(e) => setEmail(e.target.value)} />
          </Field>
          <Field label="Contact phone">
            <TextInput value={phone} onChange={(e) => setPhone(e.target.value)} />
          </Field>
        </div>
        <Field label="Logo (PNG, ≤2 MB)" hint={branding?.hasLogo ? "A logo is saved." : undefined}>
          <input
            type="file"
            accept="image/png"
            onChange={(e) => onLogo(e.target.files?.[0])}
            className="block w-full text-sm text-[#bbb] file:mr-3 file:cursor-pointer file:rounded-lg file:border file:border-[#2a2a2a] file:bg-transparent file:px-3 file:py-1.5 file:text-sm file:text-white"
          />
        </Field>
        <Field
          label="Report protection password"
          hint={
            branding?.hasPassword
              ? "A password is set. Leave blank to keep it; reports are locked against editing."
              : "Optional. If set, reports can be read but not edited without it."
          }
        >
          <TextInput
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder={branding?.hasPassword ? "•••••••• (set)" : "Leave blank for none"}
            autoComplete="off"
          />
        </Field>
        <ErrorNote message={error} />
        <div className="flex items-center gap-2">
          <PrimaryButton onClick={() => void save()} disabled={busy}>
            Save branding
          </PrimaryButton>
          {saved && <span className="text-xs text-emerald-400">Saved.</span>}
        </div>
      </div>
    </Card>
  );
}
