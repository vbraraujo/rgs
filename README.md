# rgs

`rgs` e uma TUI vim-like para diagnostico de sistemas Linux. Foco em coleta modular de dados,
diagnosticos automaticos, snapshots antes/depois e geracao de prompts tecnicos para IA.
O nome RGS é uma referência ao gigante da mitologia grega conhecido como Argos Panoptes, famoso por ter cem olhos e apontando para uma vigilância ampla e constante.

## Visao geral
- Dashboards principais: Hardware (cards), Software (kernel/servicos/pacotes/sandboxes/config),
  Analise (problemas detectados, classificacao, triagem e investigacao).
- Hardware em cards (CPU, memoria, discos/FS, rede, sensores, energia, GPU/video, monitores,
  audio, microfones, bluetooth, USB, portas e cameras) com saude/tendencia.
- Discos/FS inclui "Top consumers (quick)" para logs e containers (sem varrer o disco inteiro).
- Alertas/diagnosticos com severidade e detalhamento.
- Snapshots leves/completos para comparacao antes/depois.
- Diff de snapshots para hardware, storage, drivers/config e pacotes.
- Geracao de prompt estruturado para IA a partir de alertas e problemas da Analise.
- Overlay "explain" para entender valores e suas fontes.
- Logs relevantes por subsistema com visualizador e busca.
- Degradacao graciosa quando dados nao estao disponiveis.

## Dashboards
- Hardware: "o que existe e como esta" (estado fisico e sensores).
- Software: "o que roda, o que mudou, o que pode impactar" (kernel, drivers, servicos, pacotes,
  sandboxes e configuracao).
- Analise: centro de triagem e classificacao (problemas detectados + investigacao guiada).

## Analise automatica e investigacao
- Problemas unificados a partir de diagnosticos existentes (hardware + software + logs).
- Cada problema recebe severidade, classificacao e confianca.
- Triagem guiada opcional (atalho `t` ou `:triage`) para priorizar problemas e ajustar janela de logs.
- Modo Investigacao: resumo, evidencias, logs correlatos e acoes (prompts, snapshots, relatorios).

## Arquitetura
```
core/        modelos e contexto de privilegios
providers/   coleta (proc/sys/sysinfo/logs)
diagnostics/ regras de diagnostico
logs/        contratos de logs
snapshot/    criacao, persistencia e diff
prompt/      geracao de prompts IA + redacao
tui/         interface e navegacao
config/      configuracoes
```

O core trabalha com capacidades abstratas (CpuMetrics, DiskMetrics, Logs). Providers definem o backend,
coletam dados com proveniencia e lidam com permissao. A UI apenas consome o modelo e alertas.

## Privilegios
- Detecta UID 0 e expõe `PrivilegeContext`.
- Quando nao-root: coleta maximo possivel via `/proc` e `/sys`, marca campos indisponiveis como
  "Requer privilegios (root)" e informa a fonte que seria usada.
- Barra de status indica `Mode: root` ou `Mode: unprivileged`.
- Cards indicam quantidade de campos restritos e telas de detalhe listam motivo + requisito.

## Navegacao vim-like
- Paineis: `1` hardware, `2` software, `3` analise, `4` alertas, `5` snapshots
- Dashboard: `h/l` troca card, `j/k` move selecao dentro do card, `Ctrl-d/Ctrl-u` rolagem,
  mouse wheel quando disponivel
- Listas: `j/k` selecao, `Ctrl-d/Ctrl-u` pagina, `gg/G` topo/fim, `Tab` alterna foco lista/logs
- `Enter`: detalhe
- Discos/FS detalhe: selecione Logs/Containers e pressione `Enter` para abrir lista
- Na lista de Logs/Containers, `Enter` abre painel com detalhes do item
- `q`: voltar/fechar painel
- `?`: ajuda
- `e`: explicar valor selecionado no dashboard
- `/`: buscar, `n/N`: proximo/anterior
- `Enter` em detalhe: abrir log selecionado
- Analise: `Enter` abre Investigacao, `h/l` troca abas, `t` abre triagem guiada
- Acoes:
  - `p`: prompt IA curto
  - `P`: prompt IA completo
  - `y`: copiar prompt (clipboard)
  - `w`: salvar prompt em arquivo
  - `S`: snapshot rapido
  - `b`/`a`: snapshot before/after (Investigacao)
  - `r`: exportar relatorio (Investigacao)
- Command mode `:`:
  - `:snap list`
  - `:snap create <tag>`
  - `:snap diff <a> <b>`
  - `:export prompt <alert_id>`
  - `:set refresh=5s`
  - `:filter severity>=warning`
  - `:triage`

## Snapshots
Diretorio padrao: `~/.local/share/rgs/snapshots/`

Snapshots leves incluem:
- sistema (distro, kernel, arquitetura, uptime)
- inventario resumido (filesystems/uso)
- consumidores de storage (journal, /var/log, runtimes de containers)
- estado de software (kernel/drivers/servicos/config)
- pacotes instalados (quando detectado)
- logs recentes filtrados

Snapshots completos adicionam mais logs e sensores (quando disponiveis).

## Storage consumers (logs/containers)
- Objetivo: apontar rapidamente quem consome mais espaco sem varrer todo o disco.
- Logs:
  - journal: detecta `/var/log/journal` (persistente) e `/run/log/journal` (volatil).
  - `/var/log`: soma tamanhos e lista top arquivos (metadados apenas).
- Containers:
  - docker: `/var/lib/docker`
  - containerd: `/var/lib/containerd`
  - podman root: `/var/lib/containers`
  - podman user: `~/.local/share/containers` (quando permitido)
- Medicao e cache:
  - tamanho de diretorios e top arquivos sao calculados em background e cacheados por alguns minutos.
  - enquanto calcula, a UI indica "calculando...".
- Permissoes:
  - se houver `PermissionDenied`, a UI mostra `restrito (root)` e indica o path afetado.
  - execute com `sudo` para medir tamanhos completos quando necessario.
- Status:
  - ok < 2GB, warn >= 2GB, critical >= 10GB (heuristica simples; pode virar config).
- Diff de snapshots mostra crescimento/queda dessas categorias em bytes e percentual.

## Privacidade
Default: `strict`. Redacao basica para:
- hostname
- username (strict)
- IPs publicos (IPv4)

Snapshots e prompts registram o nivel de privacidade utilizado.

## Uso rapido
```bash
cargo run --release
```

Snapshots via CLI:
```bash
cargo run --release -- snap list
cargo run --release -- snap create pre-upgrade
cargo run --release -- snap diff <a> <b>
```

Modo de privacidade via CLI:
```bash
cargo run --release -- --privacy strict
```

## MVP atual
- Dashboards de Hardware, Software e Analise (triagem + Investigacao)
- Tela de alertas + detalhe
- Geracao de prompt IA (alertas e problemas)
- Snapshots leves (create/list)
- Diff de snapshots com pacotes/drivers/config

## Logs
- Quando `journalctl` esta disponivel, ele e usado como backend para logs do kernel.
- Caso contrario, ha fallback para arquivos em `/var/log`.
- Telas de detalhe mostram "Logs relevantes" por subsistema (kernel, unidades, arquivos).
- Logs especificos exibem o conteudo integral; logs gerais exibem trechos filtrados.
- Na lista de logs, `/` busca e `n/N` navega pelos resultados.
- Visualizador: `j/k` scroll, `Ctrl-d/Ctrl-u` page, `gg/G` topo/fim, `/` busca, `n/N` prox/ant, `t` wrap.
- Logs restritos aparecem na lista e explicam quando exigem root/grupo.

## Observacoes
- Alguns backends exigem permissao elevada (ex.: logs do kernel).
- Dados ausentes nunca quebram a UI; sao marcados como indisponiveis.
- Modulos de memoria (SMBIOS/DMI) e detalhes de energia podem exigir root; use sudo quando preciso.
