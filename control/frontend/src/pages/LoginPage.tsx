import { useEffect, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { ArrowRight, KeyRound } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { api } from "@/lib/api";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import type { ApiError, AuthOptions } from "@/lib/types";
import { JoltLogo, JoltMark } from "@/components/brand/JoltLogo";

// The single sign-on callback sends the browser back here with one of these
// codes when it cannot sign the person in.
const ssoErrors: Record<string, string> = {
  oidc_state_invalid: "O login por SSO expirou ou não foi iniciado aqui. Tente novamente.",
  oidc_denied: "O provedor de identidade não autorizou o login.",
  oidc_failed: "Não foi possível concluir o login por SSO.",
  oidc_unavailable: "O provedor de identidade não está acessível no momento.",
  oidc_no_access: "Sua conta não pertence a nenhum grupo com acesso à torre.",
  oidc_username_conflict:
    "Já existe um usuário local com esse nome. Peça a um administrador para resolver.",
  oidc_disabled_user: "Seu usuário está desativado.",
  insecure_transport:
    "A Control Tower exige HTTPS para manter a sessão. Acesse por HTTPS.",
};

export default function LoginPage() {
  const { login } = useAuth();
  const [searchParams] = useSearchParams();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(() => {
    const code = searchParams.get("error");
    if (!code) return "";
    // An own-property check keeps codes such as __proto__ from reaching the
    // object's prototype.
    return Object.hasOwn(ssoErrors, code)
      ? ssoErrors[code]
      : ssoErrors.oidc_failed;
  });
  const [submitting, setSubmitting] = useState(false);
  const [options, setOptions] = useState<AuthOptions | null>(null);

  useEffect(() => {
    let active = true;
    api
      .authOptions()
      .then((result) => {
        if (active) setOptions(result);
      })
      // Without the options the password form still works.
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const sso = options?.oidc.enabled ? options.oidc : null;

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      await login(username, password);
      setPassword("");
    } catch (err) {
      setError((err as ApiError)?.message || "Falha ao entrar.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="grid min-h-screen lg:grid-cols-2">
      <div className="relative isolate hidden flex-col justify-between overflow-hidden border-r bg-sidebar p-16 lg:flex">
        <div
          aria-hidden="true"
          className="absolute inset-0 -z-10 bg-brand-grid mask-[radial-gradient(ellipse_at_30%_40%,black,transparent_75%)]"
        />
        <JoltMark
          glow
          aria-hidden="true"
          className="absolute -right-24 -bottom-16 -z-10 w-[28rem] opacity-15"
        />
        <JoltLogo className="text-2xl" />
        <div className="grid gap-6">
          <p className="font-mono text-xs uppercase tracking-widest text-brand">
            Jolt network
          </p>
          <h1 className="text-5xl font-semibold leading-tight tracking-tight">
            Seus arquivos.
            <br />
            <span className="text-brand-gradient">Sob seu comando.</span>
          </h1>
          <p className="max-w-md text-muted-foreground">
            Uma torre de controle privada para navegar e operar seus nodes sem
            abrir o filesystem dos servidores.
          </p>
        </div>
        <div className="flex items-center gap-2 font-mono text-xs text-muted-foreground">
          <span className="size-1.5 rounded-full bg-brand" />
          <span className="size-1.5 rounded-full bg-brand/60" />
          <span className="size-1.5 rounded-full bg-brand/30" />
          Conexão direta entre nodes
        </div>
      </div>

      <div className="flex flex-col items-center justify-center gap-8 p-6">
        <JoltLogo className="text-2xl lg:hidden" />
        <Card className="w-full max-w-md">
          <CardHeader>
            <p className="font-mono text-xs uppercase tracking-widest text-muted-foreground">
              Acesso protegido
            </p>
            <CardTitle className="text-2xl">Bem-vindo de volta</CardTitle>
            <CardDescription>Sessão protegida e auditável</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4">
            {sso?.login_url ? (
              <>
                <a
                  href={sso.login_url}
                  className={buttonVariants({ variant: "outline" })}
                >
                  <KeyRound /> Entrar com {sso.display_name || "SSO"}
                </a>
                <div className="flex items-center gap-3 text-xs text-muted-foreground">
                  <Separator className="flex-1" />
                  ou
                  <Separator className="flex-1" />
                </div>
              </>
            ) : null}
            <form className="grid gap-4" onSubmit={handleSubmit}>
              <div className="grid gap-2">
                <Label htmlFor="username">Usuário</Label>
                <Input
                  id="username"
                  value={username}
                  autoComplete="username"
                  required
                  autoFocus
                  onChange={(e) => setUsername(e.target.value)}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="password">Senha</Label>
                <Input
                  id="password"
                  type="password"
                  value={password}
                  autoComplete="current-password"
                  required
                  onChange={(e) => setPassword(e.target.value)}
                />
              </div>
              {error ? (
                <p className="text-sm text-destructive">{error}</p>
              ) : null}
              <Button type="submit" disabled={submitting}>
                Entrar na torre <ArrowRight />
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
