# qiq-wire

<img src="https://github.com/user-attachments/assets/424b4ae5-02e6-4604-9bcf-61baffe5ddac" align="right" alt="qiq-wire" width="300">

O qiq-wire é um sniffer de pacotes feito do zero em Python. Ele lê os bytes direto da placa de rede e decodifica cada camada à mão, para mostrar o que os analisadores prontos escondem.

- **Sem dependências:** só a biblioteca padrão, com `struct` e operações bit a bit.
- **Um parser por protocolo:** Ethernet, IPv4, TCP, UDP e DNS, cada um no seu arquivo.
- **Lê DNS:** mostra a consulta, a resposta e o IPv4 resolvido.
- **Resumo no fim:** `Ctrl+C` lista os 10 domínios mais consultados.

<p align="center">
  <img src="docs/terminal.png" alt="Saída do qiq-wire com uma resposta de DNS decodificada e o ranking de domínios" width="560">
</p>

<p align="center"><sub>Saída real, capturada com um servidor DNS local de demonstração.</sub></p>

---

**projeto pessoal** · Python, raw sockets, Linux · [portfólio](https://vhbrilhante.github.io/portifolio/)

---

## Como funciona

```mermaid
flowchart TD
    R["raw socket AF_PACKET"] --> E["Ethernet<br/>MACs e tipo"]
    E -->|"tipo IPv4"| I["IPv4<br/>TTL, origem e destino"]
    I -->|"protocolo 6"| T["TCP<br/>portas, sequência e flags"]
    I -->|"protocolo 17"| U["UDP<br/>portas e tamanho"]
    U -->|"porta 53"| D["DNS<br/>domínio, tipo e resposta"]
    D --> C["ranking de domínios"]
```

1. O socket `AF_PACKET` entrega o quadro inteiro, como ele passou pela placa.
2. Os 14 primeiros bytes são o cabeçalho **Ethernet**: MAC de destino, MAC de origem e o tipo do que vem dentro.
3. Se for **IPv4**, o tamanho do cabeçalho diz onde começa a próxima camada, e o campo protocolo diz qual é ela.
4. **TCP** e **UDP** mostram as portas. As conhecidas aparecem com o nome do serviço.
5. Na porta 53, o conteúdo é lido como **DNS**. Cada domínio entra na contagem final.

## Uso

Precisa de Linux, Python 3 e root, porque abre um raw socket.

<details><summary><b>Mostrar os comandos</b></summary>

1. Baixe o projeto:

    ```sh
    git clone https://github.com/vhbrilhante/QIQ-WIRE.git
    cd QIQ-WIRE
    ```

2. Escolha o que capturar:

    ```sh
    sudo python3 main.py          # todo o tráfego
    sudo python3 main.py --dns    # só UDP, onde passa o DNS
    sudo python3 main.py --tcp    # só TCP
    ```

3. Aperte `Ctrl+C` para encerrar e ver o ranking de domínios.

</details>

<details><summary><b>Estrutura das pastas</b></summary>

```
main.py               captura, filtros e saída no terminal
parsers/              um arquivo por protocolo
constants/ports.py    portas conhecidas
utils/formatters.py   formatação de endereços
```

</details>

## O que já lê

| Protocolo | O que mostra |
| --- | --- |
| Ethernet | MAC de origem e destino, tipo do protocolo |
| IPv4 | versão, tamanho do cabeçalho, TTL, origem e destino |
| TCP | portas, serviço conhecido, sequência, confirmação e flags |
| UDP | portas, serviço conhecido e tamanho |
| DNS | consulta ou resposta, domínio, tipo e o IPv4 resolvido (registro A) |

## Próximos passos

- ICMP, ARP, HTTP e IPv6
- Filtros de pacote e registro do tráfego
- Exportar para PCAP
- Mini IDS e acompanhamento de conexões

## Aviso

Projeto de estudo. Não substitui Wireshark nem tcpdump. Use só em redes suas ou com autorização.
