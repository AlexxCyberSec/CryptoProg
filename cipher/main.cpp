#include <iostream>
#include <fstream>
#include <string>

#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/files.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>

using namespace std;
using namespace CryptoPP;

// Шифрование файла
void encrypt(const string& inFile, const string& outFile, const string& pass) {
    AutoSeededRandomPool rng;
    
    // Генерируем соль и IV
    byte salt[8], iv[16];
    rng.GenerateBlock(salt, 8);
    rng.GenerateBlock(iv, 16);
    
    // Генерируем ключ из пароля
    byte key[16];
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf2;
    pbkdf2.DeriveKey(key, 16, 0, (byte*)pass.data(), pass.size(), salt, 8, 1000);
    
    // Шифруем
    CBC_Mode<AES>::Encryption encryptor(key, 16, iv);
    
    // Записываем соль и IV в начало файла
    FileSink out(outFile.c_str());
    out.Put(salt, 8);
    out.Put(iv, 16);
    
    // Шифруем и добавляем к файлу
    FileSource(inFile.c_str(), true,
        new StreamTransformationFilter(encryptor,
            new Redirector(out)
        )
    );
    
    cout << "Файл зашифрован: " << outFile << endl;
}

// Дешифрование файла
void decrypt(const string& inFile, const string& outFile, const string& pass) {
    // Открываем входной файл
    FileSource source(inFile.c_str(), false);
    
    // Читаем соль
    byte salt[8];
    source.Pump(8);
    source.Get(salt, 8);
    
    // Читаем IV
    byte iv[16];
    source.Pump(16);
    source.Get(iv, 16);
    
    // Генерируем ключ из пароля
    byte key[16];
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf2;
    pbkdf2.DeriveKey(key, 16, 0, (byte*)pass.data(), pass.size(), salt, 8, 1000);
    
    // Дешифруем
    CBC_Mode<AES>::Decryption decryptor(key, 16, iv);
    
    // Продолжаем чтение и дешифрование
    source.Attach(
        new StreamTransformationFilter(decryptor,
            new FileSink(outFile.c_str())
        )
    );
    
    // Читаем остаток файла
    source.PumpAll();
    
    cout << "Файл расшифрован: " << outFile << endl;
}

int main(int argc, char* argv[]) {
    if (argc != 5) {
        cout << "Использование:" << endl;
        cout << "  Шифрование: " << argv[0] << " enc входной выходной пароль" << endl;
        cout << "  Дешифрование: " << argv[0] << " dec входной выходной пароль" << endl;
        cout << "Пример:" << endl;
        cout << "  " << argv[0] << " enc file.txt file.enc mypassword" << endl;
        cout << "  " << argv[0] << " dec file.enc file.txt mypassword" << endl;
        return 1;
    }
    
    string mode = argv[1];
    string input = argv[2];
    string output = argv[3];
    string password = argv[4];
    
    try {
        if (mode == "enc") {
            encrypt(input, output, password);
        } else if (mode == "dec") {
            decrypt(input, output, password);
        } else {
            cout << "Ошибка: используйте 'enc' или 'dec'" << endl;
            return 1;
        }
    } catch(const exception& e) {
        cout << "Ошибка: " << e.what() << endl;
        return 1;
    }
    
    return 0;
}
