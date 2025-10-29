import javax.swing.*;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.util.HashMap;

public class SAESEncryptor extends JFrame {
    private JTextField plaintextInput;
    private JTextField ciphertextInput;
    private JTextField keyInput;
    private JTextField ivInput;
    private JTextArea outputArea;
    private JComboBox<String> modeSelector;

    // S-box 和逆 S-box
    private static final char[] S_BOX = {
            0x9, 0x4, 0xA, 0xB, 0xD, 0x1, 0x8, 0x5, 0x6, 0x2, 0x0, 0x3, 0xC, 0xE, 0xF, 0x7
    };

    private static final char[] INVERSE_S_BOX = {
            0xA, 0x5, 0x9, 0xB, 0x1, 0x7, 0x8, 0xF, 0x6, 0x0, 0x2, 0x3, 0xC, 0x4, 0xD, 0xE
    };

    // GF(2^4) 乘法矩阵用于 MixColumns
    private static final int[][] MIX_COLUMNS_MATRIX = {
            {1, 4},
            {4, 1}
    };

    private static final int[][] INVERSE_MIX_COLUMNS_MATRIX = {
            {9, 2},
            {2, 9}
    };

    public SAESEncryptor() {
        setTitle("S-AES");
        setSize(700, 600);
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setLocationRelativeTo(null);

        // 创建 UI 组件
        JLabel plaintextLabel = new JLabel("明文 :");
        plaintextInput = new JTextField(16);
        JLabel ciphertextLabel = new JLabel("密文 :");
        ciphertextInput = new JTextField(16);
        JLabel keyLabel = new JLabel("密钥 :");
        keyInput = new JTextField(12); // 支持三重加密的最大 48 位密钥
        JLabel ivLabel = new JLabel("初始向量 :");
        ivInput = new JTextField(4);
        modeSelector = new JComboBox<>(new String[]{"单次", "双重", "三重", "CBC"});
        JButton encryptButton = new JButton("加密");
        JButton decryptButton = new JButton("解密");
        JButton mitmButton = new JButton("中间相遇攻击");
        outputArea = new JTextArea(10, 20);
        outputArea.setEditable(false);
        JScrollPane scrollPane = new JScrollPane(outputArea);
        JLabel outputLabel = new JLabel("输出:");

        // 布局设置
        JPanel panel = new JPanel();
        panel.setLayout(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 5, 5, 5);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        gbc.gridx = 0;
        gbc.gridy = 0;
        panel.add(plaintextLabel, gbc);

        gbc.gridx = 1;
        gbc.gridy = 0;
        panel.add(plaintextInput, gbc);

        gbc.gridx = 0;
        gbc.gridy = 1;
        panel.add(ciphertextLabel, gbc);

        gbc.gridx = 1;
        gbc.gridy = 1;
        panel.add(ciphertextInput, gbc);

        gbc.gridx = 0;
        gbc.gridy = 2;
        panel.add(keyLabel, gbc);

        gbc.gridx = 1;
        gbc.gridy = 2;
        panel.add(keyInput, gbc);

        gbc.gridx = 0;
        gbc.gridy = 3;
        panel.add(ivLabel, gbc);

        gbc.gridx = 1;
        gbc.gridy = 3;
        panel.add(ivInput, gbc);

        gbc.gridx = 0;
        gbc.gridy = 4;
        panel.add(new JLabel("模式:"), gbc);

        gbc.gridx = 1;
        gbc.gridy = 4;
        panel.add(modeSelector, gbc);

        gbc.gridx = 0;
        gbc.gridy = 5;
        panel.add(encryptButton, gbc);

        gbc.gridx = 1;
        gbc.gridy = 5;
        panel.add(decryptButton, gbc);

        gbc.gridx = 0;
        gbc.gridy = 6;
        panel.add(mitmButton, gbc);

        gbc.gridx = 0;
        gbc.gridy = 7;
        panel.add(outputLabel, gbc);

        gbc.gridx = 0;
        gbc.gridy = 8;
        gbc.gridwidth = 2;
        panel.add(scrollPane, gbc);

        add(panel);

        // 加密按钮动作
        encryptButton.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                String plaintext = plaintextInput.getText();
                String key = keyInput.getText().trim();
                String iv = ivInput.getText().trim();
                String mode = (String) modeSelector.getSelectedItem();

                if (validateInput(key, iv, mode)) {
                    String encryptedData = encrypt(plaintext, key, iv, mode);
                    outputArea.setText("加密数据:\n" + encryptedData);
                } else {
                    JOptionPane.showMessageDialog(null, "输入无效。请输入正确的值。");
                }
            }
        });

        // 解密按钮动作
        decryptButton.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                String ciphertext = ciphertextInput.getText();
                String key = keyInput.getText().trim();
                String iv = ivInput.getText().trim();
                String mode = (String) modeSelector.getSelectedItem();

                if (validateInput(key, iv, mode)) {
                    String decryptedData = decrypt(ciphertext, key, iv, mode);
                    outputArea.setText("解密数据:\n" + decryptedData);
                } else {
                    JOptionPane.showMessageDialog(null, "输入无效。请输入正确的值。");
                }
            }
        });

        // 中间相遇攻击按钮动作
        mitmButton.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                String plaintext = plaintextInput.getText();
                String ciphertext = ciphertextInput.getText();

                String[] keys = meetInTheMiddleAttack(plaintext, ciphertext);
                if (keys != null) {
                    outputArea.setText("找到的密钥: K1 = " + keys[0] + ", K2 = " + keys[1]);
                } else {
                    outputArea.setText("未找到密钥。");
                }
            }
        });
    }

    private boolean validateInput(String key, String iv, String mode) {
        int keyLength = mode.equals("单次") ? 4 : (mode.equals("三重") ? 12 : 8);
        return key.matches("[0-9A-Fa-f]{" + keyLength + "}") && (mode.equals("CBC") ? iv.matches("[0-9A-Fa-f]{4}") : true);
    }

    private String encrypt(String plaintext, String key, String iv, String mode) {
        switch (mode) {
            case "单次":
                return singleEncrypt(plaintext, key.substring(0, 4));
            case "双重":
                return doubleEncrypt(plaintext, key);
            case "三重":
                return tripleEncrypt(plaintext, key);
            case "CBC":
                return encryptCBC(plaintext, key, iv);
            default:
                return null;
        }
    }

    private String decrypt(String ciphertext, String key, String iv, String mode) {
        switch (mode) {
            case "单次":
                return singleDecrypt(ciphertext, key.substring(0, 4));
            case "双重":
                return doubleDecrypt(ciphertext, key);
            case "三重":
                return tripleDecrypt(ciphertext, key);
            case "CBC":
                return decryptCBC(ciphertext, key, iv);
            default:
                return null;
        }
    }

    private String singleEncrypt(String data, String key) {
        StringBuilder encryptedOutput = new StringBuilder();
        int[] keySchedule = keyExpansion(hexStringToIntArray(key));

        for (int i = 0; i < data.length(); i += 2) {
            int[] state = createState(data, i);
            encryptBlock(state, keySchedule);
            appendStateToOutput(encryptedOutput, state);
        }

        return encryptedOutput.toString();
    }

    private String singleDecrypt(String data, String key) {
        StringBuilder decryptedOutput = new StringBuilder();
        int[] keySchedule = keyExpansion(hexStringToIntArray(key));

        for (int i = 0; i < data.length(); i += 2) {
            int[] state = createState(data, i);
            decryptBlock(state, keySchedule);
            appendStateToOutput(decryptedOutput, state);
        }

        return decryptedOutput.toString();
    }

    private String doubleEncrypt(String data, String key) {
        String key1 = key.substring(0, 4);
        String key2 = key.substring(4, 8);
        return singleEncrypt(singleEncrypt(data, key1), key2);
    }

    private String doubleDecrypt(String data, String key) {
        String key1 = key.substring(0, 4);
        String key2 = key.substring(4, 8);
        return singleDecrypt(singleDecrypt(data, key2), key1);
    }

    private String tripleEncrypt(String data, String key) {
        String key1 = key.substring(0, 4);
        String key2 = key.substring(4, 8);
        String key3 = key.substring(8, 12);
        return singleEncrypt(singleEncrypt(singleEncrypt(data, key1), key2), key3);
    }

    private String tripleDecrypt(String data, String key) {
        String key1 = key.substring(0, 4);
        String key2 = key.substring(4, 8);
        String key3 = key.substring(8, 12);
        return singleDecrypt(singleDecrypt(singleDecrypt(data, key3), key2), key1);
    }

    private String encryptCBC(String plaintext, String key, String iv) {
        String key1 = key.substring(0, 4);
        String key2 = key.substring(4, 8);

        StringBuilder encryptedOutput = new StringBuilder();

        int[] keySchedule1 = keyExpansion(hexStringToIntArray(key1));
        int[] keySchedule2 = keyExpansion(hexStringToIntArray(key2));
        int[] ivState = hexStringToIntArray(iv);

        for (int i = 0; i < plaintext.length(); i += 2) {
            int[] state = createState(plaintext, i);

            for (int j = 0; j < 4; j++) {
                state[j] ^= ivState[j];
            }

            encryptBlock(state, keySchedule1);
            encryptBlock(state, keySchedule2);

            appendStateToOutput(encryptedOutput, state);
            ivState = state.clone();
        }

        return encryptedOutput.toString();
    }

    private String decryptCBC(String ciphertext, String key, String iv) {
        String key1 = key.substring(0, 4);
        String key2 = key.substring(4, 8);

        StringBuilder decryptedOutput = new StringBuilder();

        int[] keySchedule1 = keyExpansion(hexStringToIntArray(key1));
        int[] keySchedule2 = keyExpansion(hexStringToIntArray(key2));
        int[] ivState = hexStringToIntArray(iv);

        for (int i = 0; i < ciphertext.length(); i += 2) {
            int[] state = createState(ciphertext, i);
            int[] currentCiphertext = state.clone();

            decryptBlock(state, keySchedule2);
            decryptBlock(state, keySchedule1);

            for (int j = 0; j < 4; j++) {
                state[j] ^= ivState[j];
            }

            appendStateToOutput(decryptedOutput, state);
            ivState = currentCiphertext.clone();
        }

        return decryptedOutput.toString();
    }

    private int[] createState(String data, int index) {
        int[] state = new int[4];
        state[0] = index < data.length() ? data.charAt(index) >> 4 : 0;
        state[1] = index < data.length() ? data.charAt(index) & 0x0F : 0;
        state[2] = (index + 1) < data.length() ? data.charAt(index + 1) >> 4 : 0;
        state[3] = (index + 1) < data.length() ? data.charAt(index + 1) & 0x0F : 0;
        return state;
    }

    private void appendStateToOutput(StringBuilder output, int[] state) {
        output.append((char) ((state[0] << 4) | state[1]));
        output.append((char) ((state[2] << 4) | state[3]));
    }

    private void encryptBlock(int[] state, int[] keySchedule) {
        addRoundKey(state, keySchedule, 0);
        subNibbles(state);
        shiftRows(state);
        mixColumns(state);
        addRoundKey(state, keySchedule, 1);
        subNibbles(state);
        shiftRows(state);
        addRoundKey(state, keySchedule, 2);
    }

    private void decryptBlock(int[] state, int[] keySchedule) {
        addRoundKey(state, keySchedule, 2);
        inverseShiftRows(state);
        inverseSubNibbles(state);
        addRoundKey(state, keySchedule, 1);
        inverseMixColumns(state);
        inverseShiftRows(state);
        inverseSubNibbles(state);
        addRoundKey(state, keySchedule, 0);
    }

    private int[] hexStringToIntArray(String hex) {
        int[] result = new int[4];
        for (int i = 0; i < 4; i++) {
            result[i] = Integer.parseInt(hex.substring(i, i + 1), 16);
        }
        return result;
    }

    private int[] keyExpansion(int[] key) {
        int[] w = new int[6];
        w[0] = (key[0] << 4) | key[1];
        w[1] = (key[2] << 4) | key[3];
        w[2] = w[0] ^ 0b10000000 ^ subNib(rotNib(w[1]));
        w[3] = w[2] ^ w[1];
        w[4] = w[2] ^ 0b00110000 ^ subNib(rotNib(w[3]));
        w[5] = w[4] ^ w[3];
        return w;
    }

    private int subNib(int nibble) {
        return (S_BOX[nibble >> 4] << 4) | S_BOX[nibble & 0x0F];
    }

    private int rotNib(int word) {
        return ((word & 0x0F) << 4) | ((word & 0xF0) >> 4);
    }

    private void addRoundKey(int[] state, int[] keySchedule, int round) {
        int key = keySchedule[round * 2] << 8 | keySchedule[round * 2 + 1];
        for (int i = 0; i < 4; i++) {
            state[i] ^= (key >> (12 - i * 4)) & 0x0F;
        }
    }

    private void subNibbles(int[] state) {
        for (int i = 0; i < 4; i++) {
            state[i] = S_BOX[state[i]];
        }
    }

    private void inverseSubNibbles(int[] state) {
        for (int i = 0; i < 4; i++) {
            state[i] = INVERSE_S_BOX[state[i]];
        }
    }

    private void shiftRows(int[] state) {
        int temp = state[2];
        state[2] = state[3];
        state[3] = temp;
    }

    private void inverseShiftRows(int[] state) {
        int temp = state[3];
        state[3] = state[2];
        state[2] = temp;
    }

    private void mixColumns(int[] state) {
        int[] temp = new int[4];
        temp[0] = gfMult(state[0], MIX_COLUMNS_MATRIX[0][0]) ^ gfMult(state[2], MIX_COLUMNS_MATRIX[0][1]);
        temp[1] = gfMult(state[1], MIX_COLUMNS_MATRIX[0][0]) ^ gfMult(state[3], MIX_COLUMNS_MATRIX[0][1]);
        temp[2] = gfMult(state[0], MIX_COLUMNS_MATRIX[1][0]) ^ gfMult(state[2], MIX_COLUMNS_MATRIX[1][1]);
        temp[3] = gfMult(state[1], MIX_COLUMNS_MATRIX[1][0]) ^ gfMult(state[3], MIX_COLUMNS_MATRIX[1][1]);
        System.arraycopy(temp, 0, state, 0, 4);
    }

    private void inverseMixColumns(int[] state) {
        int[] temp = new int[4];
        temp[0] = gfMult(state[0], INVERSE_MIX_COLUMNS_MATRIX[0][0]) ^ gfMult(state[2], INVERSE_MIX_COLUMNS_MATRIX[0][1]);
        temp[1] = gfMult(state[1], INVERSE_MIX_COLUMNS_MATRIX[0][0]) ^ gfMult(state[3], INVERSE_MIX_COLUMNS_MATRIX[0][1]);
        temp[2] = gfMult(state[0], INVERSE_MIX_COLUMNS_MATRIX[1][0]) ^ gfMult(state[2], INVERSE_MIX_COLUMNS_MATRIX[1][1]);
        temp[3] = gfMult(state[1], INVERSE_MIX_COLUMNS_MATRIX[1][0]) ^ gfMult(state[3], INVERSE_MIX_COLUMNS_MATRIX[1][1]);
        System.arraycopy(temp, 0, state, 0, 4);
    }

    private int gfMult(int a, int b) {
        int result = 0;
        while (b > 0) {
            if ((b & 1) != 0) {
                result ^= a;
            }
            a <<= 1;
            if ((a & 0x10) != 0) {
                a ^= 0x13; // x^4 + x + 1
            }
            b >>= 1;
        }
        return result & 0x0F;
    }

    private String[] meetInTheMiddleAttack(String plaintext, String ciphertext) {
        HashMap<String, String> intermediateValues = new HashMap<>();

        // 尝试所有可能的 K1
        for (int k1 = 0x0000; k1 <= 0xFFFF; k1++) {
            String key1 = String.format("%04X", k1);
            String intermediate = singleEncrypt(plaintext, key1);
            intermediateValues.put(intermediate, key1);
        }

        // 尝试所有可能的 K2
        for (int k2 = 0x0000; k2 <= 0xFFFF; k2++) {
            String key2 = String.format("%04X", k2);
            String intermediate = singleDecrypt(ciphertext, key2);

            // 检查中间值是否匹配
            if (intermediateValues.containsKey(intermediate)) {
                // 找到匹配的中间值
                String key1 = intermediateValues.get(intermediate);
                return new String[]{key1, key2};
            }
        }

        // 未找到密钥
        return null;
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            SAESEncryptor encryptor = new SAESEncryptor();
            encryptor.setVisible(true);
        });
    }
}