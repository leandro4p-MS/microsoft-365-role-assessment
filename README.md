# Assessment de roles do Microsoft 365

Inventário de atribuições administrativas do **Microsoft Entra ID**, **Microsoft Defender XDR** e **Microsoft Purview**. O [script PowerShell](./Get-M365RolePermissionsReport.ps1) reúne roles, grupos, membros e escopos disponíveis nas fontes consultadas e gera um relatório navegável para revisão de acessos.

Use o inventário para responder:

- Quais roles e role groups foram encontrados, inclusive os que não têm atribuições?
- Quem recebeu acesso diretamente e quem aparece por associação a um grupo?
- Quais roles são nativas ou customizadas quando a fonte informa essa distinção? Quais funções estão associadas a cada role group do Purview?
- Onde há bons candidatos a remover acessos redundantes, reduzir escopo ou substituir acesso permanente por ativação just-in-time (JIT)?

> **Limite importante:** este é um inventário das fontes consultadas, não um cálculo de permissões efetivas. O script lê dados do tenant e gera arquivos locais; não altera roles, membros ou políticas e não configura o Privileged Identity Management (PIM).

## O que é coletado

| Workload | Fonte | Dados coletados |
|---|---|---|
| Microsoft Entra ID | Microsoft Graph `v1.0`, RBAC de diretório | Definições nativas e customizadas, ações permitidas, atribuições ativas, elegibilidades PIM visíveis e escopo de diretório. O script tenta identificar sessões ativadas via PIM e mostrar o término da ativação. |
| Microsoft Defender XDR | Microsoft Graph `beta`, `/roleManagement/defender` | Definições e ações do Unified RBAC, atribuições, membros e IDs de escopos retornados. A API beta pode mudar. |
| Microsoft Purview | Security & Compliance PowerShell | Role groups, roles que compõem cada grupo, descrições disponíveis e membros diretos. O script não identifica de forma confiável quais role groups são customizados nem enumera as ações individuais de cada role. |

Quando o membro atribuído é um grupo com ID resolvível no Entra, o script mantém a linha do grupo e tenta acrescentar os membros transitivos via Graph. As linhas derivadas indicam o grupo de origem em `ViaGroup`, não a cadeia completa de aninhamento. **Role group** é o agrupador de funções no Purview; **grupo em `ViaGroup`** é o caminho de acesso do membro. São informações diferentes.

## Pré-requisitos

- PowerShell com acesso aos serviços Microsoft 365 e uma identidade autorizada a ler as fontes escolhidas.
- `Microsoft.Graph.Authentication` para Entra, Defender e expansão de grupos.
- `ExchangeOnlineManagement` para conectar ao Security & Compliance PowerShell quando Purview estiver selecionado.
- `ImportExcel` para exportar XLSX. É opcional: sem ele, o script gera CSVs.

Instalação no escopo do usuário:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Install-Module ExchangeOnlineManagement -Scope CurrentUser
Install-Module ImportExcel -Scope CurrentUser # Opcional
```

No modo interativo, o script solicita os escopos Graph `RoleManagement.Read.Directory`, `RoleEligibilitySchedule.Read.Directory`, `RoleAssignmentSchedule.Read.Directory`, `RoleManagement.Read.Defender` e `Directory.Read.All`. A lista solicitada é a mesma mesmo que você selecione um subconjunto de workloads. Revise e aprove o consentimento conforme o processo da sua organização. O consentimento Graph não concede, por si só, acesso aos cmdlets do Purview: valide que a conta pode ler os role groups e seus membros. Verifique também o licenciamento e a autorização aplicáveis para leitura de dados PIM.

## Executar o assessment

No diretório que contém o script, substitua os valores de exemplo pelos do seu tenant:

```powershell
.\Get-M365RolePermissionsReport.ps1 `
  -Workloads Entra,Defender,Purview `
  -TenantId '<GUID-do-tenant>' `
  -UserPrincipalName 'auditor@contoso.onmicrosoft.com' `
  -IncludeEmptyRoles `
  -OutputPath 'C:\Reports\M365Roles'
```

**Antes de interpretar os resultados:** confira se a conta usada no Purview pertence ao mesmo tenant do Graph. `-TenantId` valida o contexto Graph solicitado; o script não valida a correspondência entre as duas sessões. `-UserPrincipalName` direciona o login interativo do Purview, não o do Graph.

| Parâmetro | Quando usar |
|---|---|
| `-Workloads` | Executar todos os workloads (padrão) ou selecionar um subconjunto, como `Entra,Purview`. |
| `-IncludeEmptyRoles` | Incluir as definições ou role groups sem membros ou atribuições coletadas. Use para inventário de catálogo e revisão de roles sem uso. Sem o parâmetro, o foco são itens com atribuições ou membros coletados. |
| `-SkipGroupExpansion` | Inventariar atribuições diretas a usuários e grupos sem enumerar membros transitivos. Não use para responder quem recebe acesso via grupo. |
| `-OutputPath` | Escolher a pasta local dos relatórios. Por padrão, é o diretório de trabalho atual. |
| `-TenantId`, `-UseDeviceCode` | Fixar o tenant Graph e, com ambos informados, autenticar o Graph por código de dispositivo. Isso não altera a autenticação do Purview. |

O script também aceita autenticação por aplicativo com `-TenantId`, `-ClientId` e `-CertificateThumbprint`. Para Purview nesse modo, informe ainda `-Organization` com o domínio `onmicrosoft.com` do tenant. Configure previamente o certificado, as permissões de aplicativo e a autorização de cada serviço: os escopos delegados do modo interativo não se aplicam a esse modo. Use uma identidade de coleta dedicada e valide os cmdlets de leitura no seu ambiente antes de automatizar.

## Ler os relatórios

Cada execução gera `RolePermissionsReport_<data>.html` e, quando `ImportExcel` está disponível, `RolePermissionsReport_<data>.xlsx`. Sem o módulo, o script gera CSVs separados por `;`. A data no nome tem precisão de minuto; use pastas distintas para preservar execuções feitas no mesmo minuto.

| Aba no XLSX / sufixo no CSV | Como usar |
|---|---|
| `Resumo` | Triagem por workload. Os totais de atribuições e elegibilidades contam **linhas**, inclusive expansão de grupos. Não use esses totais como contagem de concessões originais. A métrica “Usuários únicos” também pode incluir outros tipos de identidade. |
| `RoleGroups_Roles` | Revisar o catálogo coletado, as descrições, o indicador `IsBuiltIn` quando disponível e as ações retornadas. Campos vazios no Purview não significam ausência de permissão. |
| `Membros` | Principal fonte para saneamento. Cruze workload, role ou role group, identidade, tipo de atribuição, escopo e `ViaGroup`. |
| `PorUsuario` | Localizar concentração de acessos entre workloads. É uma visão condensada, pode incluir identidades não humanas e não substitui o detalhe de `Membros`. |
| `Avisos` | Identificar falhas, permissões insuficientes ou itens não coletados antes de comunicar resultados. A ausência de avisos não amplia a cobertura do script. |

No HTML, use a busca para localizar roles, nomes ou UPNs e abra o item para ver os membros e escopos. Para uma análise de acesso, mantenha separados estes três casos:

1. **Concessão direta:** a identidade é alvo da atribuição e `ViaGroup` está vazio. A identidade-alvo pode ser um usuário, uma aplicação ou o próprio grupo.
2. **Acesso via grupo:** `ViaGroup` identifica o grupo atribuído do qual a identidade foi expandida. Se a mesma identidade também tem concessão direta, registre os dois caminhos antes de propor qualquer remoção.
3. **Elegibilidade PIM:** indica possibilidade de ativação, não acesso ativo. Se a atribuição ao grupo é elegível, as linhas expandidas não são concessões PIM individuais. Para saber quem pode ativar a associação ao grupo, consulte o PIM for Groups separadamente.

### O que precisa ser validado fora do relatório

- **Entra:** uma linha marcada como “Ativo (permanente)” não prova que o acesso não expira. O script usa esse rótulo se não correlacionar a atribuição com uma ativação PIM, inclusive quando a leitura de ativações falha. Confira atribuições ativas temporárias e suas datas no PIM. A expansão mostra os membros retornados naquele momento, não todos os elegíveis a entrar no grupo.
- **Defender:** confirme quais workloads aplicam Unified RBAC e complemente a análise com os acessos concedidos por roles do Entra ou por outros modelos aplicáveis. `Todos` é o rótulo usado quando o script não recebe IDs de escopo, não uma confirmação de escopo irrestrito.
- **Purview:** confirme no portal a origem nativa/customizada do role group, o escopo por membro, as expirações e as funções que permitem as operações de interesse. O valor fixo `Organização` não prova acesso organizacional. Revise também roles concedidas no Entra que possam se sobrepor a escopos mais restritos no Purview.
- **Grupos:** falhas de expansão ou objetos não resolvidos não equivalem a grupos vazios. Confirme a associação e o tipo de grupo nas fontes originais quando quiser remover acessos ou migrar aquele grupo para PIM.

## Do inventário ao saneamento

1. **Registrar a linha de base.** Guarde a data da coleta, o tenant, os workloads validados e quais fontes ficaram parciais. Não transforme “não coletado” em “sem acesso”.
2. **Revisar as concessões de maior impacto.** Comece por acesso administrativo amplo, capacidade de conceder privilégios, acesso a conteúdo sensível e roles customizadas sem responsável conhecido. Valide o acesso no portal com o responsável pelo serviço.
3. **Separar concessões redundantes de permissões distintas.** Duas entradas com a mesma role podem ter escopos diferentes. Confirme a combinação de role, identidade, caminho, escopo e vigência antes de marcar um caminho como redundante.
4. **Registrar uma decisão por concessão.** Use, por exemplo, `Manter`, `Remover`, `Reduzir escopo`, `Migrar para PIM de role`, `Avaliar PIM for Groups` ou `Exceção`. Registre a justificativa, o responsável e a evidência utilizada. Não trate falta de evidência como autorização para remover.
5. **Testar em piloto e coletar novamente.** Compare a linha de base com a nova coleta e confira no portal se a mudança preservou somente o acesso aprovado.

Campos sugeridos para a fila de trabalho:

| Campo | O que registrar |
|---|---|
| Workload e função | Role ou role group, identificação estável quando disponível, origem nativa/customizada/não identificada e funções associadas. |
| Identidade e caminho | Alvo da atribuição e, se diferente, quem recebe o acesso; direto ou via grupo, registrando caminhos paralelos. |
| Escopo e vigência | Escopo confirmado e acesso ativo permanente, ativo temporário, elegível ou não verificado. |
| Decisão e evidência | Ação proposta, justificativa, responsável, validação no portal e resultado do piloto. |

## Escolher o modelo de PIM

| Cenário | Modelo recomendado |
|---|---|
| Atribuição de role do Entra compatível com PIM | Usar elegibilidade na própria role, com o menor escopo necessário. Quando a operação precisa ser gerida por equipe, avaliar atribuir a role como elegível a um grupo atribuível a roles com membros ativos. |
| Role do Defender ou role group do Purview sem PIM nativo para aquela concessão | Avaliar **PIM for Groups** se o workload aceitar um grupo compatível para aquela atribuição. O grupo mantém a concessão e as pessoas tornam-se elegíveis à associação. Valide a compatibilidade exata, o tempo de propagação e a revogação no próprio serviço. |
| Identidade não humana, conta de emergência ou grupo incompatível | Tratar como exceção, com responsável e controles específicos. Não migrar automaticamente para o fluxo de ativação de usuários. |

Grupos dinâmicos ou sincronizados do ambiente local não são elegíveis para PIM for Groups. Não presuma que todo tipo de grupo aceito pelo Entra também serve para um role group específico. Para roles do **Entra** que concedem acesso à administração do Purview, Exchange ou SharePoint, consulte a recomendação da Microsoft para ativar a **role**, e não a associação ao grupo, quando usar esse desenho em equipe.

**Roteiro de piloto:** escolha uma operação de teste e uma conta sem outra concessão equivalente. Confirme que ela não executa a operação antes da ativação, consegue executá-la durante a janela aprovada e volta a não conseguir após a expiração e propagação. Registre os horários e resultados. Só substitua os acessos permanentes após validar também que o menor escopo necessário foi preservado.

## Publicação e proteção dos dados

O código e este guia podem ser compartilhados separadamente dos dados coletados. **Não publique os relatórios reais** (HTML, XLSX ou CSV), capturas de tela do ambiente, inventários de grupos, identidades, IDs de tenant nem certificados ou segredos. Para exemplos públicos, use dados fictícios e revise os arquivos selecionados antes do commit. Guarde os relatórios reais em local restrito e aplique a política de retenção da organização.

## Referências

- [Microsoft Entra: conceitos das APIs de PIM](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-apis)
- [Microsoft Entra: PIM for Groups e modelos de ativação](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/concept-pim-for-groups)
- [Microsoft Entra: planejar uma implantação de PIM](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-deployment-plan)
- [Microsoft Defender XDR: ativar Unified RBAC por workload](https://learn.microsoft.com/en-us/defender-xdr/activate-defender-rbac)
- [Microsoft Graph: atribuições do Unified RBAC do Defender](https://learn.microsoft.com/en-us/graph/api/rbacapplicationmultiple-list-roleassignments?view=graph-rest-beta)
- [Microsoft Purview: permissões e role groups](https://learn.microsoft.com/en-us/purview/purview-permissions)
