# ScxttZarek Windows Tools

**v0.1.1-beta · 7 utilitários locais**

Ferramentas independentes, em uma CLI compartilhada. Sem telemetria, instalador, permissões administrativas ou dependências externas (Python 3.11+). A saída é JSON.

## Uso

Abra o PowerShell na pasta do projeto. Use `py -3 tools.py --help` no Windows, ou `python3 tools.py --help` no Linux/macOS.

| Ferramenta | Exemplo |
|---|---|
| Disk Analyzer | `py -3 tools.py disk "C:\\Users" --limit 20` |
| Duplicate Finder | `py -3 tools.py duplicates "C:\\MinhaPasta"` |
| System Info | `py -3 tools.py system` |
| Network Tester | `py -3 tools.py network example.com --port 443` |
| Startup Manager | `py -3 tools.py startup list` |
| Batch Renamer | `py -3 tools.py rename "C:\\MinhaPasta" --prefix foto_` |
| File Integrity | `py -3 tools.py integrity arquivo.zip` |

## Mudanças da beta 0.1.1

- System Info inclui RAM física em bytes quando o sistema oferece uma consulta suportada.
- Detecção de reparse points no Windows, inclusive em Python 3.11.
- Nomes reservados e destinos incompatíveis são rejeitados antes da renomeação.
- Network Tester reutiliza a resolução DNS e testa os endereços encontrados.

## Segurança

- Disk Analyzer mede tamanhos lógicos, não espaço alocado; ignora links simbólicos/junções e relata erros.
- Duplicate Finder identifica grupos por tamanho e SHA-256, separa hard links (nomes diferentes do mesmo arquivo físico), evita comparar arquivos que mudam durante a leitura e não exclui arquivos.
- Network Tester consulta o host indicado (DNS, TCP e ICMP se o ping estiver disponível). ICMP pode ser bloqueado mesmo com TCP funcional. `--timeout` limita TCP/ping; o resolvedor DNS do sistema pode demorar mais.
- Startup Manager limita-se à pasta Inicializar do **usuário atual**; não toca registro, serviços, agendamentos nem outros usuários. Desativar move a entrada para uma pasta reversível e não exige administrador. Primeiro veja `startup disable "Atalho.lnk"`; use `--apply` só após conferir. Reative com `startup enable "Atalho.lnk" --apply`.
- Batch Renamer funciona só no primeiro nível de uma pasta. Padrão é simulação; use `--apply` após revisar. Não sobrescreve destinos e exige suporte a hard links (NTFS e sistemas compatíveis). Faça backup antes de renomear arquivos importantes.
- File Integrity calcula SHA-256; opcionalmente `--expected HASH` compara com uma referência confiável. Não substitui análise de malware.

## Testes

```sh
python -m unittest -v
```

28 testes automatizados passaram localmente em Linux, incluindo hard links, arquivos alterados, entradas inválidas, reparse points, conflitos e rollback, TCP positivo/negativo e simulação. O procedimento Windows real não foi testado no notebook do usuário. O workflow inclui Windows e Linux; resultados do CI podem ser consultados em Actions se disponíveis.

Beta: efeitos de alterações externas concorrentes, permissões especiais, FAT/exFAT, arquivos abertos e variantes de Windows não foram exaustivamente testados. Não há otimização automática do sistema.
