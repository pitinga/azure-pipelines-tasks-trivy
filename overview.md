# Trivy - Installer & Scanner for Azure Pipelines

Execute o **Trivy** em pipelines Azure DevOps utilizando duas tasks independentes: uma instala e verifica o binário oficial; a outra executa análises de segurança e gera relatórios. A instalação da extensão não requer scripts manuais.

| Task | Finalidade |
| --- | --- |
| **Trivy Installer** (`TrivyInstaller@0`) | Instala a versão estável mais recente ou uma versão fixa do Trivy, com revalidação SHA-256 do executável em cache. |
| **Trivy Scan** (`TrivyScan@0`) | Executa análises de imagens, diretórios, repositórios Git, IaC, rootfs, SBOM e Kubernetes. |

## 1. Instalar o Trivy

~~~yaml
- task: TrivyInstaller@0
  displayName: 'Trivy | Instalar'
  inputs:
    version: 'latest'
~~~

**Parâmetro `version`:** `latest` (padrão) consulta a última release estável oficial a cada execução. Também aceita uma versão fixa como `0.76.1`. Plataformas: Linux x64/ARM64, macOS x64/ARM64 e Windows x64. O cache é organizado por versão, sistema operacional e arquitetura. O executável é disponibilizado para as próximas etapas **do mesmo job**.

## 2. Analisar uma imagem no Azure Container Registry (ACR)

Para imagens privadas, autentique-se na registry com uma *service connection* antes do scan, no mesmo job:

~~~yaml
steps:
- task: Docker@2
  displayName: 'ACR | Login'
  inputs:
    command: 'login'
    containerRegistry: 'MinhaServiceConnectionACR'

- task: TrivyInstaller@0
  inputs:
    version: 'latest'

- task: TrivyScan@0
  displayName: 'Trivy | Analisar imagem'
  inputs:
    command: 'image'
    target: 'meuacr.azurecr.io/minha-api:$(Build.BuildId)'
    scanners: 'vuln,secret'
    severity: 'HIGH,CRITICAL'
    ignoreUnfixed: true
    format: 'json'
    output: '$(Build.ArtifactStagingDirectory)/trivy.json'
    exitCode: '1'

- task: PublishPipelineArtifact@1
  displayName: 'Publicar relatório'
  condition: always()
  inputs:
    targetPath: '$(Build.ArtifactStagingDirectory)'
    artifact: 'trivy-report'
~~~

**Política de falha:** `exitCode: '1'` reprova o job quando o Trivy encontra achados dentro dos filtros configurados; `exitCode: '0'` apenas reporta. Erros de execução continuam reprovando a task.

## 3. Outros tipos de análise

**Código-fonte / diretório local:**

~~~yaml
- task: TrivyScan@0
  inputs:
    command: 'fs'
    target: '$(Build.SourcesDirectory)'
    scanners: 'vuln,secret,misconfig'
    severity: 'MEDIUM,HIGH,CRITICAL'
    format: 'sarif'
    output: '$(Build.ArtifactStagingDirectory)/trivy.sarif'
    exitCode: '0'
~~~

**Infraestrutura como código (Terraform, Kubernetes manifests etc.):**

~~~yaml
- task: TrivyScan@0
  inputs:
    command: 'config'
    target: '$(Build.SourcesDirectory)/infra'
    scanners: 'misconfig'
    format: 'table'
~~~

**Kubernetes:** use `command: 'k8s'` e um contexto de kubeconfig válido ou `cluster` como target. Configure previamente a autenticação e as permissões do agente.

## 4. Parâmetros principais da task Trivy Scan

| Parâmetro | Padrão | Descrição |
| --- | --- | --- |
| `command` | `image` | Qualquer subcomando nativo, inclusive subcomandos compostos. |
| `target` | depende do comando | Caminho, imagem com tag/digest, URL Git ou contexto Kubernetes. |
| `workingDirectory` | `$(System.DefaultWorkingDirectory)` | Diretório de trabalho. |
| `scanners` | padrão do Trivy | Ex.: `vuln,secret`, `misconfig`; varia conforme o comando. |
| `severity` | padrão do Trivy (todas) | Ex.: `UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL`. |
| `format` | padrão do Trivy | Qualquer formato aceito pelo subcomando. |
| `output` | console | Caminho do arquivo de saída. |
| `exitCode` | `0` | `0`: só informa; `1`: falha quando encontrar achados. |
| `ignoreUnfixed` | `false` | Ignora vulnerabilidades sem correção disponível. |
| `cacheDir` | vazio | Diretório de cache do banco de vulnerabilidades. |
| `ignorefile` | vazio | Arquivo `.trivyignore` ou equivalente. |
| `timeout` | vazio | Timeout, como `30m` ou `1h`. |
| `dbRepository` | vazio | Repositório alternativo para o banco de vulnerabilidades. |
| `skipDbUpdate` | `false` | Não atualiza o banco; exige cache preparado. |
| `offlineScan` | `false` | Evita parte das consultas externas; exige dados locais. |
| `insecure` | `false` | Desativa validações TLS quando aplicável (**não recomendado**). |
| `options` | vazio | Objeto JSON de flags adicionais. |
| `arguments` | vazio | Array JSON de argumentos posicionais. |

**Observação:** a disponibilidade de cada flag depende do subcomando e da versão do Trivy. Em `format: template`, use a propriedade `template`. Todas as 131 propriedades nativas estão documentadas no README. Vazio preserva os defaults nativos; true/false explícitos são encaminhados.

## 5. Autenticação, segredos e relatórios

- **ACR privado:** autentique com `Docker@2` e uma service connection ou com `AzureCLI@2` + `az acr login`. Verifique permissões de leitura da imagem.
- **Senhas/tokens:** use variáveis secretas do Azure DevOps. Não inclua credenciais em texto puro nos argumentos ou nos arquivos YAML. Quando necessário, mapeie os segredos explicitamente para o ambiente da task.
- **Secure Files:** para um `trivy.yaml` sensível, use `DownloadSecureFile@1` e use a propriedade `config` com `$(trivyConfig.secureFilePath)`.
- **Relatórios:** `json` para automações, `sarif` para ferramentas de segurança, `table` para logs e `cyclonedx`/`spdx-json` para SBOM. Publique resultados com `PublishPipelineArtifact@1` e `condition: always()`.

## 6. Requisitos

- Azure Pipelines agent >= 4.265.1 (executor exclusivo Node 24).
- Acesso à Internet para releases e banco Trivy, salvo configurações offline adequadas.
- Credenciais do ACR/Kubernetes e permissões de leitura dos alvos quando necessário.

**[Documentação completa, código-fonte e exemplos YAML](https://github.com/pitinga/azure-pipelines-tasks-trivy)** · **[Suporte e problemas](https://github.com/pitinga/azure-pipelines-tasks-trivy/issues)**

*Extensão de comunidade. O Trivy é um projeto da Aqua Security; esta extensão não é oficial da Aqua Security.*

## Instalação concorrente e CI (0.1.7)

O instalador usa lock exclusivo por versão, sistema operacional e arquitetura; aguarda até 15 minutos e revalida o cache após obter o lock. Em término abrupto, verifique `owner.json` e remova o diretório `.install-lock` somente se não houver instalação ativa. O CI valida Linux, Windows e macOS antes de empacotar o VSIX.

## Complementary security extensions

Extend Trivy scans with independent vulnerability detection and consolidated reporting.

| Extension | Purpose | Links |
| --- | --- | --- |
| Grype - Installer & Scanner | Complement Trivy with Grype vulnerability scanning and Syft for SBOM workflows. | [Marketplace](https://marketplace.visualstudio.com/items?itemName=pitinga.azure-pipelines-tasks-grype) · [GitHub](https://github.com/pitinga/azure-pipelines-tasks-grype) |
| Vulnerability Reports & Quality Gates | Consolidate native Trivy and/or Grype JSON reports, deduplicate findings and apply fix-aware security quality gates. | [Marketplace](https://marketplace.visualstudio.com/items?itemName=pitinga.pitinga-vulnerability-report-tasks) · [GitHub](https://github.com/pitinga/azure-pipelines-tasks-vulnerability-reports) |

All three extensions can be installed and used independently.

## Explore more extensions by pitinga

| Extension | Purpose | Links |
| --- | --- | --- |
| Azure Repos Git - Tasks | Automate Azure Repos Git operations in Azure Pipelines. | [Marketplace](https://marketplace.visualstudio.com/items?itemName=pitinga.azure-pipelines-tasks-git) · [GitHub](https://github.com/pitinga/azure-pipelines-tasks-git) |
| Database Migration Tasks for Flyway OSS | Install, execute and audit Flyway OSS migrations. | [Marketplace](https://marketplace.visualstudio.com/items?itemName=pitinga.pitinga-database-migration-tasks) · [GitHub](https://github.com/pitinga/azure-pipelines-tasks-flyway) |

[Complete extension catalog](https://github.com/pitinga/azure-pipelines-tasks-vulnerability-reports/blob/main/docs/EXTENSIONS.md) · [View all Marketplace extensions](https://marketplace.visualstudio.com/publishers/pitinga) · [GitHub projects](https://github.com/pitinga)
