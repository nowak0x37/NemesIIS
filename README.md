# NemesIIS Universal (CVE-2026-142748)

Ferramenta de verificação (PoC) para RCE em IIS + ASP.NET via **CVE-2026-142748**.
Suporta páginas **VB**, páginas **C#** e a rota **WinSxS**, com detecção automática
da linguagem da aplicação — o operador **não precisa saber se o host é VB ou C#**.

> ⚠️ **Uso autorizado apenas.** Este código é um PoC para laboratório e testes de
> segurança com autorização formal do proprietário do ambiente. O uso contra
> sistemas sem autorização é ilegal e antiético. Os autores não se responsabilizam
> por uso indevido.

---

## O que é

A CVE-2026-142748 permite executar código no contexto do **Application Pool** do IIS
aproveitando o parser de caminhos legado do ASP.NET (`UseLegacyPathHandling`) e o
comportamento do compilador de páginas. O script injeta um payload na URL que é
interpretado como prefixo do código-fonte de uma página `.aspx` existente, compilado
pelo ASP.NET — sem necessidade de upload de arquivos.

Existem três rotas (gadgets) implementados:

| Rota | Alvo | Linguagem |
|------|------|-----------|
| `--page` | página `.aspx` existente no webroot (ex.: `v.aspx` do lab) | VB ou C# |
| `--winsxs` | `WebAdminTool\default.aspx` dentro do `C:\Windows\WinSxS\` | VB |
| `--scan-lang` | apenas detecta se a página compila como VB ou C# | — |

## Requisitos do alvo

- IIS 7.5+ com ASP.NET 4.x (web root com permissão de leitura para o app pool).
- **Rota `--page`**: a página alvo deve existir (ex.: `v.aspx` no lab) e o
  `web.config` deve permitir caracteres no caminho:
  - `<compilation debug="false" batch="false" />`
  - `<httpRuntime requestPathInvalidCharacters="" />`
- **Rota `--winsxs`**: exige legacy path handling ativo
  (`targetFramework < 4.6.2` ou `Switch.System.IO.UseLegacyPathHandling=true`).
  A partir do patch de **08/12/2026** o Windows pode bloquear essa rota.
- Aplicações em **subdiretório** funcionam: informe o caminho base no `--host`
  (ex.: `https://host/paginas/`) ou use um caminho relativo no `--page`.

## Uso

```bash
# Rota page — VB ou C#, detecta sozinho (modo "não sei a linguagem")
python merged_universal.py --host http://192.168.1.10 --page v.aspx --cmd whoami

# Comando no header (recomendado para comandos longos / caracteres bloqueados)
python merged_universal.py --host http://192.168.1.10 --page v.aspx --lang auto --header-cmd --cmd "powershell -C whoami"

# Apenas detectar a linguagem da página
python merged_universal.py --host http://192.168.1.10 --scan-lang v.aspx

# Forçar VB ou C# explicitamente
python merged_universal.py --host http://192.168.1.10 --page v.aspx --lang vb --cmd whoami
python merged_universal.py --host http://192.168.1.10 --page v.aspx --lang cs --cmd whoami

# Aplicação em subdiretório: o caminho do --host é preservado
python merged_universal.py --host https://host/paginas/ --page default.aspx --cmd whoami
python merged_universal.py --host https://host --page paginas/default.aspx --cmd whoami

# Rota WinSxS (lista completa de diretórios conhecidos)
python merged_universal.py --host http://192.168.1.10 --winsxs --header-cmd --cmd "powershell -C whoami"

# Pasta WinSxS específica + mais níveis de traversal
python merged_universal.py --host http://192.168.1.10 --winsxs <dir> --traversal 6 --cmd whoami

# Listar os diretórios WinSxS conhecidos
python merged_universal.py --list-winsxs
```

## Opções

| Opção | Descrição |
|-------|-----------|
| `--host URL` | Alvo. Pode incluir caminho base, ex.: `https://host/paginas/` |
| `--page PAGE` | Página `.aspx` existente (relativa ao base do `--host`) |
| `--lang {vb,cs,auto}` | Linguagem: `auto` tenta VB e depois C# sem o usuário saber (default) |
| `--scan-lang PAGE` | Só detecta VB/C# e sai (exit 0 = detectado) |
| `--cmd CMD` | Comando a executar (default: `whoami`) |
| `--header-cmd` | Envia o comando no header `X-Cmd` (evita caracteres bloqueados na URL) |
| `--winsxs [DIR]` | Rota WinSxS; sem argumento tenta a lista completa |
| `--traversal N` | Segmentos `/...` da rota WinSxS (default 8) |
| `--timeout S` | Timeout por request (default 30) |
| `--log FILE` | Arquivo de log das requisicoes (default: `<HOST>.txt-log.md`) |
| `--verbose` | Mostra as tentativas e status HTTP |
| `--list-winsxs` | Lista os 46 diretórios WinSxS conhecidos e sai |

## Como funciona a detecção de linguagem (`--lang auto` / `--scan-lang`)

1. Envia um **probe VB benigno** (`Response.Write("LANGVB-<nonce>")`).
   Se o marcador voltar no corpo, a página é VB.
2. Caso contrário, envia um **probe C#** (fecha o `#line` com aspas ASCII + código + `//`).
   Se o marcador voltar, a página é C#.
3. Se o scan for inconclusivo, o script tenta **VB e depois C# às cegas** e retorna a
   saída do primeiro payload que funcionar.

## Log de requisicoes

A cada execucao o script grava todas as requisicoes e respostas (status, headers e
corpo truncado) em um arquivo markdown: `--log FILE` ou, por padrao,
`<HOST>.txt-log.md` (ex.: `192.168.1.10.txt-log.md`). Cada sessao e separada por
um cabecalho com data/hora e alvo.

## Headers de navegador (WAF)

As requisicoes sao enviadas com headers legitimos de navegador (Accept,
Accept-Encoding, Accept-Language, Sec-Fetch-*, User-Agent Chrome/Brave, sec-ch-ua,
Cookie, etc.) para reduzir bloqueios por WAF (F5/Imperva/Cloudflare). O corpo da
resposta e descomprimido automaticamente (gzip/deflate via stdlib; br/zstd se os
pacotes rotli/zstandard estiverem instalados).

> Obs.: os headers ajudam contra regras de User-Agent/referer, mas WAFs com
> fingerprint TLS (JA3) ou reputacao de IP podem continuar devolvendo 403 - nesse
> caso e preciso testar de um IP/segmento autorizado ou reproduzir o trafego real
> do navegador.

## Limitações conhecidas

- **C# via `#line`**: aspas ASCII `"` são ilegais em nomes de arquivo NTFS; o Windows
  costuma rejeitar a URL (400/404) antes de compilar. Só funciona se o `web.config`
  tiver `relaxedUrlToFileSystemMapping="true"` (e o `#line` cair em contexto de método).
- **Segmentos de URL**: segmento decodificado ≤ 255 chars (WinSxS) e ≤ 242 (rota page).
- **Caracteres bloqueados**: `%2F`, `%5C`, `%2B` e `+` costumam ser rejeitados no path —
  use `--header-cmd` para comandos que os contenham.
- **WinSxS**: não funciona se `UseLegacyPathHandling=false` (ex.: `targetFramework >= 4.6.2`
  no web.config) ou se o host foi corrigido (patch 08/12/2026). No lab, use a rota `--page`.
- **Aplicação em subdiretório**: a rota `--winsxs` parte do webroot raiz (ignora o base
  do `--host`); se a app estiver em subdiretório físico, aumente `--traversal`.

## Arquivos

- `merged_universal.py` — ferramenta principal (VB + C# + WinSxS + scan de linguagem).
- `dinosn_poc.py`, `stevenyu_rce.py`, `r0otsec_poc.py` — PoCs originais de referência.
- `r0otsec_readme.md` — write-up do pesquisador r0otsec.

## Créditos

Pesquisa e PoCs originais: **Searchlight Cyber**, **dinosn**, **stevenyu113228** e
**r0otsec**. Este repositório apenas unifica as rotas em uma única ferramenta.
Patch de mitigação da Microsoft: **08/12/2026**.
