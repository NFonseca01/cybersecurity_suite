#include <iostream>
#include <string>
#include <vector>
#include <cstring>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/time.h>

// Definición de códigos de color ANSI para estructurar la salida en la terminal Linux
#define RESET   "\033[0m"
#define GREEN   "\033[32m"
#define RED     "\033[31m"
#define BLUE    "\033[34m"

/**
 * Escanea un puerto individual TCP en el target especificado.
 * Devuelve true si el puerto está abierto, false si está cerrado o filtrado.
 */
bool scan_port(const std::string& target_ip, int port) {
    // 1. Crear el socket: 
    // AF_INET = Protocolo IPv4
    // SOCK_STREAM = Orientado a conexión (TCP)
    // 0 = Protocolo por defecto (IP)
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        // Si no se puede crear el socket, se salta el puerto (falla del sistema)
        return false;
    }

    // 2. Configurar un Timeout para no quedarnos colgados esperando puertos cerrados/filtrados.
    // Sin esto, cada puerto cerrado podría tardar hasta un minuto en responder (TCP handshake timeout).
    struct timeval timeout;
    timeout.tv_sec = 0;        // 0 segundos
    timeout.tv_usec = 200000;  // 200,000 microsegundos = 0.2 segundos
    
    // Aplicamos el timeout a las operaciones de envío (SO_SNDTIMEO) y recepción (SO_RCVTIMEO)
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    // 3. Estructurar la dirección de red del objetivo
    struct sockaddr_in target_address;
    std::memset(&target_address, 0, sizeof(target_address)); // Limpiamos la estructura con ceros
    target_address.sin_family = AF_INET;                     // Familia IPv4
    target_address.sin_port = htons(port);                   // Host-to-Network Short (convierte el puerto a Big-Endian de red)

    // Convertimos la IP de formato texto (ej. "127.0.0.1") a formato binario de red
    if (inet_pton(AF_INET, target_ip.c_str(), &target_address.sin_addr) <= 0) {
        close(sock);
        return false;
    }

    // 4. Intentar la conexión (Handshake TCP de 3 vías de bajo nivel)
    int result = connect(sock, (struct sockaddr*)&target_address, sizeof(target_address));

    // Cerramos el file descriptor del socket de inmediato para no agotar los recursos del sistema
    close(sock);

    // Si connect devuelve 0, el protocolo TCP completó la conexión => Puerto Abierto.
    return (result == 0);
}

int main(int argc, char* argv[]) {
    // Verificamos los parámetros de entrada indispensables
    if (argc < 4) {
        std::cout << BLUE << "====================================================" << RESET << std::endl;
        std::cout << "         C++ ULTRA-FAST TCP PORT SCANNER            " << std::endl;
        std::cout << BLUE << "====================================================" << RESET << std::endl;
        std::cout << "Uso: " << argv[0] << " <IP> <Puerto_Inicio> <Puerto_Fin>" << std::endl;
        std::cout << "Ejemplo: " << argv[0] << " 127.0.0.1 1 1000" << std::endl;
        return 1;
    }

    std::string target_ip = argv[1];
    int start_port = std::stoi(argv[2]);
    int end_port = std::stoi(argv[3]);

    std::cout << "[*] Iniciando escaneo en objetivo: " << target_ip << std::endl;
    std::cout << "[*] Rango de puertos: [" << start_port << " - " << end_port << "]" << std::endl;
    std::cout << "----------------------------------------------------" << std::endl;

    int open_ports_count = 0;

    // Bucle síncrono optimizado por timeouts
    for (int port = start_port; port <= end_port; ++port) {
        if (scan_port(target_ip, port)) {
            std::cout << GREEN << "[+] Puerto " << port << " [ABIERTO]" << RESET << std::endl;
            open_ports_count++;
        }
    }

    std::cout << "----------------------------------------------------" << std::endl;
    std::cout << "[+] Análisis finalizado. Se encontraron " << open_ports_count << " puertos abiertos." << std::endl;

    return 0;
}
