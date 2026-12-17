#include <iostream>
#include <string>
#include <fstream>
#include <sstream>
#include <iomanip>

#include "utf8_filesystem.h"
#include "api.h"

#ifdef _WIN32
#include <windows.h>
static std::wstring utf8_to_wide(const std::string& utf8_str) {
    if (utf8_str.empty()) return std::wstring();

    int len = MultiByteToWideChar(CP_UTF8, 0, utf8_str.c_str(), -1, NULL, 0);
    if (len <= 0) return std::wstring();

    std::wstring wide_str(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8_str.c_str(), -1, &wide_str[0], len);
    wide_str.pop_back();
    return wide_str;
}
#endif

/* Translator类 - private */
// 类型转换
std::string Translator::vector_to_hexstring(const std::vector<uint8_t>& input_data) {
    std::stringstream ss;
    ss << std::hex << std::uppercase;
    for (uint8_t byte : input_data) {
        ss << std::hex << std::setw(2) << std::setfill('0')
            << static_cast<int>(byte);
    }
    return ss.str();
}

std::string Translator::hexstring_to_ascii(const std::string& hexstring) {
    std::string ascii;

    for (size_t i = 0; i < hexstring.length(); i += 2) {
        if (i + 1 >= hexstring.length()) break;

        std::string byteStr = hexstring.substr(i, 2);
        char* endPtr;
        int byte_val = std::strtol(byteStr.c_str(), &endPtr, 16);

        if (byte_val >= 32 && byte_val <= 126) {
            ascii += static_cast<char>(byte_val);
        }
        else {
            ascii += '.';
        }
    }

    return ascii;
}

std::string Translator::generate_file_display(const std::vector<uint8_t>& input_data, unsigned int basic_address) {
    std::string hexadecimal_view;
    std::string raw_data;
    std::string ascii;
    std::stringstream ss;
    unsigned int temporary_address = 0;
    size_t j = 0;

    raw_data.append(vector_to_hexstring(input_data));
    size_t num = raw_data.length();

    ascii = hexstring_to_ascii(raw_data);

    for (size_t i = 0; i < num; i++) {
        if (i % 32 == 0) {
            ss.str("");
            ss.clear();
            ss << std::hex << std::uppercase;
            ss << std::hex << std::setw(8) << std::setfill('0') << (basic_address + temporary_address);
            hexadecimal_view.append(ss.str());
            hexadecimal_view.append("    ");
            temporary_address += 16;
        }

        hexadecimal_view += (raw_data[i]);
        if ((i + 1) % 2 == 0) {
            hexadecimal_view += " ";
        }
        if (i % 32 == 31) {
            hexadecimal_view += "   ";
            hexadecimal_view.append(ascii, (i + 1) / 2 - 16, 16);
            hexadecimal_view += "\r\n";
        }
    }

    if ((num - 1) % 32 != 31) {
        size_t temp = 31 - ((num - 1) % 32);
        temp += (temp / 2 + 3);
        hexadecimal_view.append(temp, ' ');
    }

    return hexadecimal_view;
}

// 单块翻译
std::string Translator::single_item_degree_translator(Core::Severity severity) {
    std::string degree;
    switch (severity) {
    case Core::Severity::INFO_LOW:
        degree = "【信息】";
        break;
    case Core::Severity::SUSPICIOUS:
        degree = "【可疑】";
        break;
    case Core::Severity::WARNING_MED:
        degree = "【警告】";
        break;
    case Core::Severity::ERROR_HIGH:
        degree = "【错误】";
        break;
    default:
        degree = "【未知】";
        break;
    }

    return degree;
}

std::string Translator::single_item_translator(Core::Diagnostic single_item) {
    std::string individual_result;

    switch (single_item.category) {
    case Core::DiagCategory::ABNORMAL_LENGTH: {
        individual_result += single_item_degree_translator(single_item.severity);
        individual_result += single_item.description;
        individual_result += "长度异常，实际长度：";
        individual_result += uint_to_hex_string(single_item.actual_value);
        individual_result += "字节";
        break;
    }
    case Core::DiagCategory::ADDITIONAL_INFORMATION: {
        individual_result += single_item.info2;
        break;
    }
    case Core::DiagCategory::ADDRESS_OUT_OF_RANGE: {
        individual_result += single_item_degree_translator(single_item.severity);
        individual_result += single_item.description;
        individual_result += " -> ";
        individual_result += single_item.field_name;
        individual_result += "地址超过文件/内存范围，值：";
        individual_result += uint_to_hex_string(single_item.address);
        break;
    }
    case Core::DiagCategory::DETAILED_INFORMATION: {
        individual_result += single_item_degree_translator(single_item.severity);
        individual_result += single_item.description;
        individual_result += " -> ";
        individual_result += single_item.field_name;
        individual_result += "：";
        individual_result += single_item.info1;
        break;
    }
    case Core::DiagCategory::EXCURSION_ANOMALY: {
        individual_result += single_item_degree_translator(single_item.severity);
        individual_result += single_item.description;
        individual_result += " -> ";
        individual_result += single_item.field_name;
        individual_result += "所示地址异常，值：";
        individual_result += uint_to_hex_string(single_item.address);
        break;
    }
    case Core::DiagCategory::INDEXED_ISSUE: {
        individual_result += single_item_degree_translator(single_item.severity);
        individual_result += single_item.description;
        individual_result += "[";
        individual_result += uint_to_dec_string(single_item.index);
        individual_result += "]";
        individual_result += single_item.info1;
        break;
    }
    case Core::DiagCategory::INVALID_VALUE: {
        individual_result += single_item_degree_translator(single_item.severity);
        individual_result += single_item.description;
        individual_result += " -> ";
        individual_result += single_item.field_name;
        individual_result += "字段值无效，实际值：";
        individual_result += uint_to_hex_string(single_item.actual_value);
        break;
    }
    case Core::DiagCategory::REGULAR_ISSUE: {
        individual_result += single_item_degree_translator(single_item.severity);
        individual_result += single_item.description;
        individual_result += single_item.info1;
        break;
    }
    case Core::DiagCategory::RELATIONSHIP_ISSUE: {
        individual_result += single_item_degree_translator(single_item.severity);
        individual_result += single_item.description;
        individual_result += " -> ";
        individual_result += single_item.field_name;
        individual_result += "与";
        individual_result += single_item.compared_description;
        individual_result += " -> ";
        individual_result += single_item.compared_field_name;
        individual_result += "：";
        individual_result += single_item.info1;
        break;
    }
    case Core::DiagCategory::STRUCTURE_MISSING: {
        individual_result += single_item_degree_translator(single_item.severity);
        individual_result += single_item.description;
        individual_result += "区域缺失";
        break;
    }
    case Core::DiagCategory::VALUE_MISMATCH: {
        individual_result += single_item_degree_translator(single_item.severity);
        individual_result += single_item.description;
        individual_result += " -> ";
        individual_result += single_item.field_name;
        individual_result += "字段异常，期望/阈值/参考值：";
        individual_result += uint_to_hex_string(single_item.expected_value);
        individual_result += "，实际值：";
        individual_result += uint_to_hex_string(single_item.actual_value);
    }
    }

    return individual_result;
}

std::string Translator::get_sct_address_table() {
    // 用于 SectionHeader -> Name 字段转ASCII码显示用
    auto to_ascii_string = [](const uint8_t Name[8]) -> std::string {
        std::string result;
        result.reserve(8);
        for (int i = 0; i < 8; ++i) {
            char c = static_cast<char>(Name[i]);
            if (c >= 32 && c <= 126) {
                result.push_back(c);
            }
        }
        return result;
        };

    std::string table;
    table += "\n【节区文件地址表】\n";
    table += "序号\t|节区名称\t|起始偏移\t|结束偏移\t|数据长度\t|对齐长度\n";
    for (size_t i = 0; i < data_container.storage_interval_table.size(); i++) {
        table += std::to_string(i+1) + "\t|";
        table += to_ascii_string(data_container.sectionheaders[i].Name) + "    \t|";
        table += uint_to_hex_string(data_container.storage_interval_table[i].begin) + "\t|";
        table += uint_to_hex_string(data_container.storage_interval_table[i].end) + "\t|";
        table += uint_to_hex_string(data_container.storage_interval_table[i].size) + "\t|";
        table += uint_to_hex_string(data_container.storage_interval_table[i].alignment_length);
        table += "\n";
    }
    table += "注：结束偏移含对齐\n";

    table += "\n【节区内存地址表】\n";
    table += "序号\t|节区名称\t|起始偏移\t|结束偏移\t|数据长度\t|对齐长度\n";
    for (size_t i = 0; i < data_container.memory_interval_table.size(); i++) {
        table += std::to_string(i+1) + "\t|";
        table += to_ascii_string(data_container.sectionheaders[i].Name) + "    \t|";
        table += uint_to_hex_string(data_container.memory_interval_table[i].begin) + "\t|";
        table += uint_to_hex_string(data_container.memory_interval_table[i].end) + "\t|";
        table += uint_to_hex_string(data_container.memory_interval_table[i].size) + "\t|";
        table += uint_to_hex_string(data_container.memory_interval_table[i].alignment_length);
        table += "\n";
    }
    table += "注：结束偏移含对齐\n";

    return table;
}

std::string Translator::get_import_descriptor_table() {
    std::string table;

	table += "\n【IMAGE_IMPORT_DESCRIPTOR】\n";
	table += "序号\t|OriginalFirstThunk\t|Name\t|FirstThunk\n";
    for(size_t i = 0; i < data_container.import_descriptor.size(); i++) {
        table += std::to_string(i+1) + "\t|";
        table += uint_to_hex_string(data_container.import_descriptor[i].OriginalFirstThunk) + "\t|";
        table += uint_to_hex_string(data_container.import_descriptor[i].Name) + "\t|";
        table += uint_to_hex_string(data_container.import_descriptor[i].FirstThunk);
        table += "\n";
	}

	return table;
}

std::string Translator::get_INT_table() {
    std::string table;
	bool is_32bit = (data_container.comprehensive_info.file_identification == "32位");
	bool is_64bit = (data_container.comprehensive_info.file_identification == "64位");

    table += "\n【INT表】\n";
	table += "序号\t|INT值\n";
    if (is_32bit) {
        for (size_t i = 0; i < recheck_container.in_module_info32.size(); i++) {
            table += std::to_string(i+1) + "\t|";
            for(size_t j = 0; j < recheck_container.in_module_info32[i].IMAGE_THUNK_DATA32.size(); j++) {
                if(j > 0) {
                    table += " \t|";
				}
                table += uint_to_hex_string(recheck_container.in_module_info32[i].IMAGE_THUNK_DATA32[j]);
                table += "\n";
            }
		}
    }
    else {
        for (size_t i = 0; i < recheck_container.in_module_info64.size(); i++) {
            table += std::to_string(i + 1) + "\t|";
            for (size_t j = 0; j < recheck_container.in_module_info64[i].IMAGE_THUNK_DATA64.size(); j++) {
                if (j > 0) {
                    table += " \t|";
                }
                table += uint_to_hex_string(recheck_container.in_module_info64[i].IMAGE_THUNK_DATA64[j]);
                table += "\n";
            }
        }
    }
    return table;
}

std::string Translator::get_import_module_name(){
    std::string table;
    return table;
}

// 整合翻译
std::string Translator::basic_file_info_translator() {
    std::string basic_info;
    basic_info += "【基础扫描信息】\n\n";
    basic_info += ("模式：" + data_container.comprehensive_info.file_identification + "\n"); // 32位或64位
    basic_info += ("架构：" + data_container.comprehensive_info.architecture + "\n");
    basic_info += ("文件大小：" + uint_to_dec_string(data_container.comprehensive_info.file_size_copy) + "字节\n");

    return basic_info;
}

std::string Translator::aggregate_info_translator(){
    std::string agrt_info;

    agrt_info += get_sct_address_table();
    agrt_info += get_import_descriptor_table();

    return agrt_info;
}

std::string Translator::detailed_file_info_translator() {
    std::string detailed_info;

    detailed_info += "\n【详细信息】\n";
    if (data_container.num_of_scanned_blocks >= 1) {
        for (size_t i = 0; (i < data_container.diarelist.size()) && (i < data_container.num_of_scanned_blocks); i++) {
            // 导入表打印折叠处理
            if (data_container.diarelist[i].component_name == "IMAGE_IMPORT_DESCRIPTOR" &&
            !data_container.diarelist[i].additional_information.empty()) {
                for (size_t temp = 0; temp < data_container.diarelist[i].additional_information.size(); temp++) {
                    detailed_info += "< ! > ";
                    detailed_info += data_container.diarelist[i].additional_information[temp];
                    detailed_info += "\n";
                }
                break;
            }
            // 正常处理
            for (size_t j = 0; j < data_container.diarelist[i].information_list.size(); j++) {
                detailed_info += single_item_translator(data_container.diarelist[i].information_list[j]);
                detailed_info += "\n";
            }
        }
    }
    else {
        detailed_info += " ！ 扫描出错了，无法获取输出范围。";
    }
    
    return detailed_info;
}

// 写文件
bool Translator::string_to_file_append(const std::string& export_filepath_utf8, const std::string& input_data) {
    auto output_file = open_ofstream(export_filepath_utf8, std::ios::app | std::ios::binary);
    if (!output_file.is_open()) {
        return false;
    }
    output_file << input_data;
    output_file.close();
    return true;
}

/* Translator类 - public */
bool Translator::hexadecimal_document_export(const std::string& export_filepath) {
    size_t file_size = data_container.comprehensive_info.file_size_copy;
    size_t offset = 0;
    size_t chunk_size = 4096;
    std::vector<uint8_t> current_data;

    while (offset < file_size) {
        size_t current_size = (chunk_size <= file_size - offset) ? chunk_size : file_size - offset;
        /*current_data.assign(
            data_container.source_file_data.begin() + offset,
            data_container.source_file_data.begin() + offset + current_size
        );*/
        if (!read_callback(current_data, offset, current_size)) {
            return false;
        }
        if (!string_to_file_append(export_filepath, generate_file_display(current_data, offset))) {
            return false;
        }

        offset += current_size;
    }
    return true;
}

bool Translator::scan_report_export(const std::string& export_filepath) {
    if (!string_to_file_append(export_filepath, basic_file_info_translator()) ||
        !string_to_file_append(export_filepath, aggregate_info_translator()) ||
        !string_to_file_append(export_filepath, detailed_file_info_translator())) {
        return false;
    }
    return true;
}

void Translator::print_report() {
    std::cout << basic_file_info_translator();
    std::cout << aggregate_info_translator();
    std::cout << detailed_file_info_translator();
}

void Translator::set_read_callback(std::function<bool(std::vector<uint8_t>&, size_t, size_t)> callback) {
    read_callback = callback;
}

/* FundamentalAnalysis类 - public */
bool FundamentalAnalysis::readfile(const std::string file_path) {
#ifdef _WIN32 // Windows平台：使用宽字符版本
    std::wstring wpath = utf8_to_wide(file_path);
    myfile_.open(wpath.c_str(), std::ios::binary);
#else         // Linux/Mac平台：直接使用UTF-8路径
    myfile_.open(file_path.c_str(), std::ios::binary);
#endif
    if (!myfile_.is_open()) {
        return false;
    }
    myfile_.seekg(0, std::ios::end);
    file_size_ = myfile_.tellg();
    myfile_.seekg(0, std::ios::beg);
    myfile_loaded_ = true;

    /* 临时方案 */
    data_manager.data_container.source_file_data.resize(2048);
    myfile_.read(reinterpret_cast<char*>(data_manager.data_container.source_file_data.data()), 2048);

    return true;
}

bool FundamentalAnalysis::check_little_endian() {
    uint32_t test = 0x12345678;
    if (*(uint8_t*)&test != 0x78) {
		return false; // 非小端序
    }
	return true;      // 小端序
}

FundamentalAnalysis::analysis_status FundamentalAnalysis::analysis_file(const std::string input_filepath) {
    if (!check_little_endian()) {
        return analysis_status::PLATFORM_NOT_SUPPORTED;
	}

    bool previous_execution_result = readfile(input_filepath);
    uint8_t execution_steps = 0; // 记录执行到多少个步骤，不管成功还是失败

    try {
        PEanalyzer target(myfile_); // 创建基础版分析对象

        /* 流水线 */
        if (previous_execution_result) {
            // 初始化工作
            data_manager.data_container.comprehensive_info.file_size_copy = target.file_size;
            if (target.file_size < 64) {
                target.small_file_processor(data_manager.data_container);
                previous_execution_result = false;
            }
        }
        if (previous_execution_result) {
            previous_execution_result = target.dosheader_analysis(data_manager.data_container);
            execution_steps++;
        }
        if (previous_execution_result) {
            previous_execution_result = target.dosstub_analysis(data_manager.data_container);
            execution_steps++;
        }
        if (previous_execution_result) {
            previous_execution_result = target.file_header_analysis(data_manager.data_container);
            execution_steps++;
        }
        if (previous_execution_result) {
            previous_execution_result = target.optional_header_analysis(data_manager.data_container);
            execution_steps++;
        }
        if (previous_execution_result) {
            previous_execution_result = target.section_headers_analysis(data_manager.data_container);
            execution_steps++;
        }
        if (previous_execution_result) {
            previous_execution_result = target.import_descriptor_seeker(data_manager.data_container);
            execution_steps++;
        }
    }
    catch (const std::runtime_error& e) {
        return analysis_status::ANALYZER_INIT_FAILED;
    }

    /* 流水线后置处理 */
    if (previous_execution_result) {
        /* 在这调文件置信度检测函数 */
        return analysis_status::SUCCESS;
    }
    else {
        std::ifstream test(input_filepath);
        switch (execution_steps) {
        case 0:
            if (!test.good()) {
                return analysis_status::FILE_NOT_FOUND;
            }
            test.close();
            return analysis_status::FILE_ACCESS_DENIED;
        default:
            data_manager.data_container.num_of_scanned_blocks = execution_steps;
            /* 在这调文件置信度检测函数 */
            return analysis_status::SUCCESS;
        }
    }
}

FundamentalAnalysis::analysis_status FundamentalAnalysis::recheck_file(const std::string input_filepath) {
    auto check_data_nonempty = [](Structuresults& data_container) -> bool {
        return data_container.structures_attributes.dos_header_normal &&
            !data_container.diarelist.empty();
        };
    if (!(check_data_nonempty(data_manager.data_container)
    && config.detailed_analysis_started)) {
        return FundamentalAnalysis::analysis_status::PROCESS_ERROR;
    }

    ReInspector enhanced_target(myfile_); // 创建增强版分析对象
    if (config.detailed_header_analysis) {
        ;
    }
    if (config.INT_analysis) {
        enhanced_target.INT_extract(data_manager.recheck_container, myfile_, data_manager.data_container);
    }
    return FundamentalAnalysis::analysis_status::SUCCESS;
}

ScanResultsDistribution FundamentalAnalysis::summary_file() {
    ScanResultsDistribution results_distrubution;

    if (myfile_loaded_ == true) {
        for (int i = 0; i < data_manager.data_container.diarelist.size(); i++) {
            for (int j = 0; j < data_manager.data_container.diarelist[i].information_list.size(); j++) {
                switch (data_manager.data_container.diarelist[i].information_list[j].severity) {
                case Core::Severity::ERROR_HIGH:
                    results_distrubution.error_distribution[i]++;
                    results_distrubution.error_num++;
                    break;
                case Core::Severity::WARNING_MED:
                    results_distrubution.warning_distribution[i]++;
                    results_distrubution.warning_num++;
                    break;
                case Core::Severity::SUSPICIOUS:
                    results_distrubution.suspicious_distribution[i]++;
                    results_distrubution.suspicious_num++;
                    break;
                case Core::Severity::INFO_LOW:
                    results_distrubution.info_distribution[i]++;
                    results_distrubution.info_num++;
                    break;
                }

                switch (data_manager.data_container.diarelist[i].information_list[j].category) {
                case Core::DiagCategory::VALUE_MISMATCH:
                    results_distrubution.type_distribution[0]++;
                    break;
                case Core::DiagCategory::INVALID_VALUE:
                    results_distrubution.type_distribution[1]++;
                    break;
                case Core::DiagCategory::EXCURSION_ANOMALY:
                    results_distrubution.type_distribution[2]++;
                    break;
                case Core::DiagCategory::ADDRESS_OUT_OF_RANGE:
                    results_distrubution.type_distribution[3]++;
                    break;
                case Core::DiagCategory::ABNORMAL_LENGTH:
                    results_distrubution.type_distribution[4]++;
                    break;
                case Core::DiagCategory::STRUCTURE_MISSING:
                    results_distrubution.type_distribution[5]++;
                    break;
                case Core::DiagCategory::DETAILED_INFORMATION:
                    results_distrubution.type_distribution[6]++;
                    break;
                case Core::DiagCategory::REGULAR_ISSUE:
                    results_distrubution.type_distribution[7]++;
                    break;
                case Core::DiagCategory::INDEXED_ISSUE:
                    results_distrubution.type_distribution[8]++;
                    break;
                case Core::DiagCategory::RELATIONSHIP_ISSUE:
                    results_distrubution.type_distribution[9]++;
                    break;
                case Core::DiagCategory::ADDITIONAL_INFORMATION:
                    results_distrubution.type_distribution[10]++;
                    break;
                }
            }
        }
    }
    else {
        results_distrubution.effective_structure = false;
        return results_distrubution;
    }

    return results_distrubution;
}

bool FundamentalAnalysis::read_source_file(std::vector<uint8_t>& buffer, const size_t offset, const size_t length){
    if (!myfile_loaded_) {
        return false;
    }
    if (offset + length > data_manager.data_container.comprehensive_info.file_size_copy) {
		return false;
    }

    std::streampos original_pos = myfile_.tellg();

    myfile_.seekg(offset, std::ios::beg);
    if (!myfile_) {
        myfile_.seekg(original_pos);
        return false;
    }

    bool rst = true;
    buffer.resize(length);
    myfile_.read(reinterpret_cast<char*>(buffer.data()), length);
    if (!myfile_) {
        std::streamsize read_count = myfile_.gcount();
        if (read_count < length) {
            buffer.resize(read_count);
        }
        rst = false;
    }

    myfile_.clear();
    myfile_.seekg(original_pos);
    
    return rst;
}

std::vector<bool> FundamentalAnalysis::check_settings() {
    return {
        config.detailed_analysis_started,
        config.detailed_header_analysis,
        config.INT_analysis
    };
}

bool FundamentalAnalysis::do_hexadecimal_export(const std::string& filepath) {
    data_manager.set_read_callback(
        [this](std::vector<uint8_t>& buffer, size_t offset, size_t length) -> bool {
            return this->read_source_file(buffer, offset, length);
        }
    );

    return data_manager.hexadecimal_document_export(filepath);
}

bool FundamentalAnalysis::do_scan_txt_export(const std::string& filepath) {
    return data_manager.scan_report_export(filepath);
}