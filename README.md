<img width="1536" height="864" alt="qiq-wire" src="https://github.com/user-attachments/assets/424b4ae5-02e6-4604-9bcf-61baffe5ddac" />

# qiq-wire

Sniffer de pacotes feito do zero em Python, com raw sockets e parsers escritos à mão, para entender como cada camada da rede funciona.

**projeto pessoal** · Python, raw sockets, Linux · [portfólio](https://vhbrilhante.github.io/portifolio/)

## Por que existe

A maioria dos analisadores esconde a parte interessante: como o pacote é decodificado. Aqui cada byte é lido à mão, com `struct` e operações bit a bit, sem biblioteca de rede de alto nível. O projeto responde perguntas como:

- Como um quadro Ethernet vira um pacote IPv4?
- De onde vêm as portas do TCP?
- Como o DNS transforma um domínio em endereço IP?

## Rodar

Precisa de Linux, Python 3 e root, porque usa raw sockets (`AF_PACKET`). Não instala nenhuma dependência.

```bash
git clone https://github.com/vhbrilhante/QIQ-WIRE.git
cd QIQ-WIRE
sudo python3 main.py          # todo o tráfego
sudo python3 main.py --dns    # só UDP, onde passa o DNS
sudo python3 main.py --tcp    # só TCP
```

`Ctrl+C` encerra e mostra os 10 domínios mais consultados.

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

## Estrutura

```
main.py                    captura, filtros e saída no terminal
parsers/                   um arquivo por protocolo: ethernet, ipv4, tcp, udp, dns
constants/ports.py         portas conhecidas
utils/formatters.py        formatação de endereços
```

## Aviso

Projeto de estudo. Não substitui Wireshark nem tcpdump. Use só em redes suas ou com autorização.
