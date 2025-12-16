#include <iostream>
#include <fstream>
#include <string>

#include <cryptopp/sha.h>
#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/files.h>

using namespace std;
using namespace CryptoPP;

int main(int argc, char* argv[]) {
    // Проверка аргументов
    if (argc != 2) {
        cout << "Использование: " << argv[0] << " <файл>" << endl;
        cout << "Пример: " << argv[0] << " test.txt" << endl;
        return 1;
    }
    
    string filename = argv[1];
    
    // Проверка существования файла
    ifstream file(filename);
    if (!file.good()) {
        cerr << "Ошибка: файл '" << filename << "' не найден!" << endl;
        return 1;
    }
    file.close();
    
    try {
        // Вычисление SHA256 хеша
        SHA256 hash;
        string digest;
        
        FileSource(filename.c_str(), true,
            new HashFilter(hash,
                new HexEncoder(
                    new StringSink(digest)
                )
            )
        );
        
        // Вывод результата
        cout << "SHA256(" << filename << ") = " << digest << endl;
        
    } catch(const exception& e) {
        cerr << "Ошибка: " << e.what() << endl;
        return 1;
    }
    
    return 0;
}
