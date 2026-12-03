# Login por SSO (OpenID Connect)

O Control Tower aceita login de pessoas por um provedor OpenID Connect (Pocket ID,
Authelia, Keycloak, Authentik e outros). O formulário de usuário e senha continua
na tela: a conta local de administrador é o acesso de emergência quando o
provedor está fora do ar.

## Como funciona

1. A tela de login consulta `GET /api/v1/control-tower/auth/options` e mostra o
   botão **Entrar com …** quando o SSO está configurado.
2. O botão leva a `/api/v1/control-tower/auth/oidc/login`, que redireciona ao
   provedor com authorization code, PKCE (S256), `state` e `nonce`. O `state`
   fica num cookie `jolt_oidc_state` (HttpOnly, SameSite=Lax, 10 minutos) e o
   resto no banco, para uso único.
3. O provedor devolve o navegador a
   `CONTROL_TOWER_PUBLIC_BASE_URL/api/v1/control-tower/auth/oidc/callback`. O
   Control Tower troca o code, valida o ID token (assinatura, `iss`, `aud`,
   expiração e `nonce`) e lê usuário e grupos. Se o ID token não trouxer os
   grupos ou o usuário, eles são buscados no endpoint userinfo, cujo `sub`
   precisa coincidir.
4. Os grupos definem o acesso (abaixo). Sem grupo mapeado, o login é negado e
   nenhuma conta é criada.
5. Na primeira vez a conta é criada (JIT). A sessão é a mesma do login por
   senha: cookie `jolt_control_session`, 12 horas.

Falhas voltam para `/login?error=<código>` com uma mensagem na tela; o motivo
detalhado fica no log e na auditoria (`login`, `denied`, `detail.method=oidc`).

## Configuração

| Variável | Padrão | Descrição |
|---|---|---|
| `CONTROL_TOWER_OIDC_ISSUER_URL` | — | Issuer do provedor. Liga o SSO. HTTPS, exceto loopback. Precisa ser idêntico ao `iss` dos tokens. |
| `CONTROL_TOWER_OIDC_CLIENT_ID` | — | Client ID registrado no provedor. Obrigatório. |
| `CONTROL_TOWER_OIDC_CLIENT_SECRET` / `_FILE` | — | Client secret. Opcional para clients públicos (PKCE). |
| `CONTROL_TOWER_OIDC_DISPLAY_NAME` | `SSO` | Texto do botão: "Entrar com …". |
| `CONTROL_TOWER_OIDC_SCOPES` | `openid profile email groups` | Escopos pedidos; precisa conter `openid`. |
| `CONTROL_TOWER_OIDC_USERNAME_CLAIM` | `preferred_username` | Claim do nome de usuário, procurada no ID token e depois no userinfo. Só quando nenhum dos dois a traz é usada a parte do `email` antes do `@`. |
| `CONTROL_TOWER_OIDC_GROUPS_CLAIM` | `groups` | Claim com a lista de grupos. |
| `CONTROL_TOWER_OIDC_ADMIN_GROUPS` | — | Grupos (separados por vírgula) que viram **admin**. |
| `CONTROL_TOWER_OIDC_OPERATOR_GROUPS` | — | Grupos que viram **operator**. |
| `CONTROL_TOWER_OIDC_ROLE_MAPPINGS` | — | `grupo=role_id,grupo=role_id`: roles customizadas por grupo. Implicam operator. |

`CONTROL_TOWER_PUBLIC_BASE_URL` é obrigatório com SSO: a redirect URI a
cadastrar no provedor é `CONTROL_TOWER_PUBLIC_BASE_URL` +
`/api/v1/control-tower/auth/oidc/callback`. Ao menos um mapeamento de grupo é
obrigatório. `CONTROL_TOWER_ADMIN_PASSWORD` continua obrigatório.

### Client secret no deploy de produção

`deploy/docker-compose.yml` monta o diretório `secrets/oidc` em
`/run/secrets/oidc`, somente leitura. Salve o secret em
`secrets/oidc/client_secret` com o arquivo em modo 600, o diretório
`secrets/oidc` em modo 700 e ambos com dono `PUID:PGID` (por exemplo
`sudo chown -R 1000:1000 secrets`). Um `chmod 600` no diretório o torna
impossível de atravessar e o secret fica ilegível. Defina no `.env`:

```sh
CONTROL_TOWER_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc/client_secret
```

Os comandos de [PRODUCTION.md](PRODUCTION.md) não mudam. Se o arquivo apontado
não puder ser lido, o Control Tower não inicia, nem mesmo para login por senha.
Sem `CONTROL_TOWER_OIDC_ISSUER_URL`, nada disso é lido e o diretório pode
ficar vazio.

O provedor é descoberto (`/.well-known/openid-configuration`) no primeiro login,
não na inicialização: o Control Tower sobe mesmo com o provedor fora, e o botão
de SSO responde "provedor indisponível" até ele voltar.

## Grupos e acesso

- O provedor é a fonte da verdade a cada login: o nível (admin/operator) e as
  roles de `CONTROL_TOWER_OIDC_ROLE_MAPPINGS` são reaplicados. O Jolt lembra
  quais roles foram concedidas pelo provedor e as remove quando deixam de ser
  concedidas, inclusive quando a entrada do mapeamento é apagada. Roles
  atribuídas à mão (mesmo que o provedor também as conceda) permanecem.
- Operator sem role não tem acesso a arquivos; use roles (pela UI ou pelo mapa)
  para conceder políticas.
- Um login que rebaixaria o último administrador ativo é recusado.
- Desativar o usuário no Jolt bloqueia o login por SSO.

## Segurança

- A conta é vinculada por `(issuer, sub)`, nunca por nome ou email. Se o nome
  vindo do provedor já pertence a outra conta (local ou de outro `sub`), o login
  é recusado com `oidc_username_conflict`; não há vínculo automático.
- Nomes são normalizados para `[A-Za-z0-9._-]`, 3 a 64 caracteres (outros
  caracteres viram `_`). Renomear a conta no Jolt não é desfeito no próximo login.
- Contas de SSO não têm senha (o hash é um marcador que nunca confere) e a API
  recusa definir uma (`password_not_applicable`).
- `return_to` aceita apenas caminhos deste site; qualquer outro valor volta para `/`.
- `recover-admin` sobre uma conta de SSO a converte em conta local com senha e
  desfaz o vínculo com o provedor.
- O logout encerra apenas a sessão do Jolt, não a do provedor.
- O primeiro usuário de SSO marca o banco com a versão de segurança 11; binários
  anteriores recusam abrir esse banco.

## Pocket ID

1. Em **OIDC Clients → Add**, nome `Jolt`, callback URL
   `https://jolt.example.com/api/v1/control-tower/auth/oidc/callback`.
   Marque **PKCE**; marque **Public client** se não quiser client secret.
2. Crie os grupos (ex.: `jolt-admins`, `jolt-users`) em **User Groups** e
   adicione as pessoas. Opcionalmente restrinja o client a esses grupos.
3. Configure:

```sh
CONTROL_TOWER_PUBLIC_BASE_URL=https://jolt.example.com
CONTROL_TOWER_OIDC_ISSUER_URL=https://id.example.com
CONTROL_TOWER_OIDC_CLIENT_ID=<client id>
CONTROL_TOWER_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc/client_secret
CONTROL_TOWER_OIDC_DISPLAY_NAME="Pocket ID"
CONTROL_TOWER_OIDC_ADMIN_GROUPS=jolt-admins
CONTROL_TOWER_OIDC_OPERATOR_GROUPS=jolt-users
```

O Pocket ID envia `preferred_username` e `groups` no ID token quando o escopo
`groups` é pedido (padrão).

## Authelia

```yaml
identity_providers:
  oidc:
    claims_policies:
      jolt:
        id_token: ['preferred_username', 'email', 'groups']
    clients:
      - client_id: 'jolt'
        client_name: 'Jolt'
        client_secret: '$pbkdf2-sha512$310000$...'  # hash do secret
        authorization_policy: 'two_factor'
        claims_policy: 'jolt'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris:
          - 'https://jolt.example.com/api/v1/control-tower/auth/oidc/callback'
        scopes: ['openid', 'profile', 'email', 'groups']
        response_types: ['code']
        grant_types: ['authorization_code']
        token_endpoint_auth_method: 'client_secret_basic'
```

```sh
CONTROL_TOWER_OIDC_ISSUER_URL=https://auth.example.com
CONTROL_TOWER_OIDC_CLIENT_ID=jolt
CONTROL_TOWER_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc/client_secret
CONTROL_TOWER_OIDC_DISPLAY_NAME=Authelia
CONTROL_TOWER_OIDC_ADMIN_GROUPS=admins
```

Desde a 4.39 o Authelia não coloca grupos no ID token sem `claims_policy`. Sem
ela o login funciona do mesmo jeito: o Control Tower busca os grupos no userinfo.

## Códigos de erro

| Código | Significado |
|---|---|
| `oidc_state_invalid` | Cookie/state ausente, divergente, já usado ou expirado. |
| `oidc_denied` | O provedor devolveu erro (ex.: `access_denied`). |
| `oidc_failed` | Token inválido (assinatura, audience, nonce), nome inválido ou falha interna. |
| `oidc_unavailable` | Provedor inacessível (discovery, token ou userinfo). |
| `oidc_no_access` | Nenhum grupo da pessoa está mapeado. |
| `oidc_username_conflict` | O nome já pertence a outra conta. |
| `oidc_disabled_user` | A conta está desativada no Jolt. |
| `insecure_transport` | `CONTROL_TOWER_SECURE_COOKIES=true` acessado sem HTTPS. |
