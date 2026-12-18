#pragma once
#include <iomanip>
#include <string>
#include <sstream>
#include <cstdint>

/*
 * ============================================================================
 *  类型转换辅助模块 - 函数速查
 * ============================================================================
 *
 *  FUNCTIONS（函数）
 *  - struct_to_hexstring()    将任意结构体转换为16进制字符串
 *  - uint_to_hex_wstring()    无符号整数（uint8_t、uint16_t等）转十六进制wstring类
 *  - vector_to_hexstring()    uint_8型vector转十六进制wstring类
 *  - hexstring_to_ascii()     十六进制wstring类转ascii码wstring类
 *  - degree_judgement()       将严重程度枚举翻译为字符串形式
 *  - string_to_wstring()      将string类转换为wstring类
 *  - generate_file_display()  源文件信息整理
 *  - result_translator()      单条扫描结果翻译
 *  - scan_summary()           结构扫描结果汇总
 *  - sheader_summary()        节区头扫描结果汇总
 *  - structure_summary()      结构信息汇总
 *
 * ============================================================================
 */

/* 工具函数 */
template<typename T>
std::wstring struct_to_hexstring(const T& data) {
    if constexpr (std::is_empty_v<T>) {
        return L"<empty struct>";
    }

    std::wstringstream wss;
    wss << std::hex << std::uppercase;
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(&data);

    for (size_t i = 0; i < sizeof(T); i++) {
        wss << std::hex << std::setw(2) << std::setfill(L'0')
            << static_cast<int>(bytes[i]);
    }

    return wss.str();
}

template<typename T>
std::wstring uint_to_hex_wstring(T num, bool with_prefix = true, int width = 8) {
    static_assert(std::is_unsigned_v<T>, "T must be unsigned integer type");

    std::wstringstream wss;

    if (with_prefix) {
        wss << L"0x";
    }

    wss << std::hex << std::uppercase;
    wss << std::setw(width) << std::setfill(L'0') << num;

    return wss.str();
}

std::wstring vector_to_hexstring(const std::vector<uint8_t>& data);
std::wstring hexstring_to_ascii(const std::wstring& hexstring);
std::wstring degree_judgement(Core::Severity severity);
std::wstring string_to_wstring(const std::string& str, UINT code_page = CP_UTF8);

/* 翻译函数 */
std::wstring generate_file_display(const Structuresults& data_container);

std::wstring result_translator(Core::Diagnostic structured_results);
std::wstring scan_summary(const Structuresults& data_container);
std::wstring sctheader_summary(const Structuresults& data_container);

std::wstring structure_display(const Structuresults& data_container, int select);