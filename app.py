from flask import Flask, request, jsonify, render_template, session, redirect, url_for, send_from_directory, g
import sqlite3
import os
from datetime import datetime, date
import hashlib
import secrets
from functools import wraps

app = Flask(__name__, template_folder='templates', static_folder='static')
app.secret_key = secrets.token_hex(32)  # Chave segura aleatória

# =====================
# CONFIGURAÇÃO DO BANCO
# =====================
DATABASE = 'banco.db'

def get_db_connection():
    """Cria conexão segura com o banco"""
    conn = sqlite3.connect(DATABASE, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')
    return conn

def init_db():
    """Inicializa o banco de dados CORRETAMENTE"""
    try:
        print("🔄 Inicializando/Recriando banco de dados...")
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # 1. PRIMEIRO: Remover tabelas antigas se existirem
        print("🗑️  Removendo tabelas antigas...")
        cursor.execute('DROP TABLE IF EXISTS agendamentos')
        cursor.execute('DROP TABLE IF EXISTS clientes')
        cursor.execute('DROP TABLE IF EXISTS servicos')
        cursor.execute('DROP TABLE IF EXISTS usuarios')
        
        # 2. CRIAR tabelas NOVAS com estrutura correta
        print("📦 Criando tabela 'usuarios'...")
        cursor.execute('''
            CREATE TABLE usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                senha_hash TEXT NOT NULL,  -- NOME CORRETO DA COLUNA
                data_criacao TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                ultimo_login TIMESTAMP
            )
        ''')
        
        print("📦 Criando tabela 'clientes'...")
        cursor.execute('''
            CREATE TABLE clientes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario_id INTEGER NOT NULL,
                nome TEXT NOT NULL,
                telefone TEXT,
                email TEXT,
                data_criacao TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (usuario_id) REFERENCES usuarios (id) ON DELETE CASCADE
            )
        ''')
        
        print("📦 Criando tabela 'servicos'...")
        cursor.execute('''
            CREATE TABLE servicos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario_id INTEGER NOT NULL,
                nome TEXT NOT NULL,
                descricao TEXT,
                imagem TEXT,
                valor REAL DEFAULT 0.00,
                duracao_minutos INTEGER DEFAULT 60,
                data_criacao TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (usuario_id) REFERENCES usuarios (id) ON DELETE CASCADE
            )
        ''')
        
        print("📦 Criando tabela 'agendamentos'...")
        cursor.execute('''
            CREATE TABLE agendamentos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario_id INTEGER NOT NULL,
                cliente_id INTEGER NOT NULL,
                servico_id INTEGER NOT NULL,
                data_agendamento DATE NOT NULL,
                hora_agendamento TIME NOT NULL,
                status TEXT DEFAULT 'pendente',
                observacoes TEXT,
                data_criacao TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (usuario_id) REFERENCES usuarios (id) ON DELETE CASCADE,
                FOREIGN KEY (cliente_id) REFERENCES clientes (id) ON DELETE CASCADE,
                FOREIGN KEY (servico_id) REFERENCES servicos (id) ON DELETE CASCADE
            )
        ''')
        
        # 3. CRIAR ÍNDICES
        print("⚡ Criando índices...")
        cursor.execute('CREATE INDEX idx_usuarios_email ON usuarios(email)')
        cursor.execute('CREATE INDEX idx_clientes_usuario ON clientes(usuario_id)')
        cursor.execute('CREATE INDEX idx_servicos_usuario ON servicos(usuario_id)')
        cursor.execute('CREATE INDEX idx_agendamentos_usuario ON agendamentos(usuario_id)')
        cursor.execute('CREATE INDEX idx_agendamentos_data ON agendamentos(data_agendamento)')
        
        conn.commit()
        conn.close()
        
        print("✅ Banco de dados RECRIADO com sucesso!")
        print("   - Coluna 'senha_hash' criada corretamente")
        print("   - Todas as relações configuradas")
        
    except Exception as e:
        print(f"❌ Erro ao criar banco: {e}")
        raise

# INICIALIZAR BANCO (vai recriar tudo)
init_db()

# =====================
# UTILITÁRIOS DE SENHA
# =====================
def hash_password(password):
    """Cria hash seguro da senha"""
    salt = os.urandom(32)
    key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
    return salt + key  # Retorna salt + hash

def verify_password(stored_password, provided_password):
    """Verifica se a senha corresponde ao hash"""
    if not stored_password:
        return False
    
    # Extrair salt (primeiros 32 bytes) e hash (restante)
    salt = stored_password[:32]
    stored_key = stored_password[32:]
    
    # Gerar hash da senha fornecida com o mesmo salt
    provided_key = hashlib.pbkdf2_hmac(
        'sha256', 
        provided_password.encode('utf-8'), 
        salt, 
        100000
    )
    
    return provided_key == stored_key

# =====================
# MIDDLEWARE
# =====================
@app.before_request
def before_request():
    """Adiciona user_id ao contexto global"""
    g.user_id = session.get('usuario_id')
    g.user_nome = session.get('usuario_nome')
    g.user_email = session.get('usuario_email')

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'usuario_id' not in session:
            if request.path.startswith('/api/'):
                return jsonify({'error': 'Não autorizado. Faça login primeiro.'}), 401
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

# =====================
# ROTAS DE PÁGINAS
# =====================
@app.route('/')
def index():
    if 'usuario_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')

@app.route('/cadastro')
def cadastro_page():
    if 'usuario_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('cadastro.html')

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html')

@app.route('/servicos')
@login_required
def servicos_page():
    return render_template('servicos.html')

@app.route('/clientes')
@login_required
def clientes_page():
    return render_template('clientes.html')

@app.route('/agendamentos')
@login_required
def agendamentos_page():
    return render_template('agendamento.html')  # Note: seu arquivo é agendamento.html

@app.route('/configuracoes')
@login_required
def configuracoes_page():
    return render_template('configuracoes.html')

# =====================
# API - AUTENTICAÇÃO
# =====================
@app.route('/api/cadastro', methods=['POST'])
def cadastro():
    """Cadastro com senha hash"""
    try:
        data = request.get_json()
        nome = data.get('nome', '').strip()
        email = data.get('email', '').lower().strip()
        senha = data.get('senha', '').strip()
        
        if not nome or not email or not senha:
            return jsonify({'success': False, 'message': 'Todos os campos são obrigatórios'}), 400
        
        if len(senha) < 6:
            return jsonify({'success': False, 'message': 'Senha deve ter pelo menos 6 caracteres'}), 400
        
        conn = get_db_connection()
        
        # Verificar se email já existe
        existente = conn.execute(
            'SELECT id FROM usuarios WHERE email = ?', (email,)
        ).fetchone()
        
        if existente:
            conn.close()
            return jsonify({'success': False, 'message': 'Email já cadastrado'}), 400
        
        # Criar hash da senha
        senha_hash = hash_password(senha)
        
        # Inserir usuário
        cursor = conn.execute(
            'INSERT INTO usuarios (nome, email, senha_hash) VALUES (?, ?, ?)',
            (nome, email, senha_hash)
        )
        usuario_id = cursor.lastrowid
        
        conn.commit()
        conn.close()
        
        # Criar sessão
        session['usuario_id'] = usuario_id
        session['usuario_nome'] = nome
        session['usuario_email'] = email
        
        return jsonify({
            'success': True,
            'message': 'Cadastro realizado!',
            'usuario': {
                'id': usuario_id,
                'nome': nome,
                'email': email
            }
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'Erro: {str(e)}'}), 500

@app.route('/api/login', methods=['POST'])
def login():
    """Login com verificação de hash"""
    try:
        data = request.get_json()
        email = data.get('email', '').lower().strip()
        senha = data.get('senha', '').strip()
        
        if not email or not senha:
            return jsonify({'success': False, 'message': 'Email e senha obrigatórios'}), 400
        
        conn = get_db_connection()
        
        # Buscar usuário pelo email
        usuario = conn.execute(
            'SELECT * FROM usuarios WHERE email = ?', (email,)
        ).fetchone()
        
        if not usuario:
            conn.close()
            return jsonify({'success': False, 'message': 'Email não cadastrado'}), 401
        
        # Verificar senha usando hash
        if not verify_password(usuario['senha_hash'], senha):
            conn.close()
            return jsonify({'success': False, 'message': 'Senha incorreta'}), 401
        
        # Atualizar último login
        conn.execute(
            'UPDATE usuarios SET ultimo_login = CURRENT_TIMESTAMP WHERE id = ?',
            (usuario['id'],)
        )
        conn.commit()
        conn.close()
        
        # Criar sessão
        session['usuario_id'] = usuario['id']
        session['usuario_nome'] = usuario['nome']
        session['usuario_email'] = usuario['email']
        
        return jsonify({
            'success': True,
            'message': 'Login realizado!',
            'usuario': {
                'id': usuario['id'],
                'nome': usuario['nome'],
                'email': usuario['email']
            }
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'Erro: {str(e)}'}), 500

@app.route('/api/logout')
@login_required
def logout():
    session.clear()
    return jsonify({'success': True, 'message': 'Logout realizado!'})

# =====================
# API - CLIENTES
# =====================
@app.route('/api/clientes', methods=['GET'])
@login_required
def get_clientes():
    """Listar clientes do usuário"""
    try:
        conn = get_db_connection()
        clientes = conn.execute(
            'SELECT id, nome, telefone, email FROM clientes WHERE usuario_id = ? ORDER BY nome',
            (g.user_id,)
        ).fetchall()
        conn.close()
        
        return jsonify([dict(cliente) for cliente in clientes])
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/clientes', methods=['POST'])
@login_required
def criar_cliente():
    """Criar novo cliente"""
    try:
        data = request.get_json()
        nome = data.get('nome', '').strip()
        
        if not nome:
            return jsonify({'success': False, 'message': 'Nome obrigatório'}), 400
        
        conn = get_db_connection()
        cursor = conn.execute(
            'INSERT INTO clientes (usuario_id, nome, telefone, email) VALUES (?, ?, ?, ?)',
            (g.user_id, nome, data.get('telefone', ''), data.get('email', ''))
        )
        conn.commit()
        cliente_id = cursor.lastrowid
        conn.close()
        
        return jsonify({
            'success': True,
            'message': 'Cliente criado!',
            'cliente_id': cliente_id
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/clientes/<int:cliente_id>', methods=['PUT'])
@login_required
def atualizar_cliente(cliente_id):
    """Atualizar cliente"""
    try:
        data = request.get_json()
        nome = data.get('nome', '').strip()
        
        if not nome:
            return jsonify({'success': False, 'message': 'Nome obrigatório'}), 400
        
        conn = get_db_connection()
        
        # Verificar se cliente pertence ao usuário
        cliente = conn.execute(
            'SELECT id FROM clientes WHERE id = ? AND usuario_id = ?',
            (cliente_id, g.user_id)
        ).fetchone()
        
        if not cliente:
            conn.close()
            return jsonify({'success': False, 'message': 'Cliente não encontrado'}), 404
        
        # Atualizar
        conn.execute(
            'UPDATE clientes SET nome = ?, telefone = ?, email = ? WHERE id = ? AND usuario_id = ?',
            (nome, data.get('telefone', ''), data.get('email', ''), cliente_id, g.user_id)
        )
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Cliente atualizado!'})
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/clientes/<int:cliente_id>', methods=['DELETE'])
@login_required
def excluir_cliente(cliente_id):
    """Excluir cliente"""
    try:
        conn = get_db_connection()
        
        # Verificar se cliente pertence ao usuário
        cliente = conn.execute(
            'SELECT id FROM clientes WHERE id = ? AND usuario_id = ?',
            (cliente_id, g.user_id)
        ).fetchone()
        
        if not cliente:
            conn.close()
            return jsonify({'success': False, 'message': 'Cliente não encontrado'}), 404
        
        # Verificar se há agendamentos associados
        agendamentos = conn.execute(
            'SELECT COUNT(*) FROM agendamentos WHERE cliente_id = ? AND usuario_id = ?',
            (cliente_id, g.user_id)
        ).fetchone()[0]
        
        if agendamentos > 0:
            conn.close()
            return jsonify({
                'success': False, 
                'message': f'Não é possível excluir. Cliente tem {agendamentos} agendamento(s) associado(s).'
            }), 400
        
        # Excluir
        conn.execute(
            'DELETE FROM clientes WHERE id = ? AND usuario_id = ?',
            (cliente_id, g.user_id)
        )
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Cliente excluído!'})
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# =====================
# API - SERVIÇOS
# =====================
@app.route('/api/servicos', methods=['GET'])
@login_required
def get_servicos():
    """Listar serviços do usuário"""
    try:
        conn = get_db_connection()
        servicos = conn.execute(
            'SELECT id, nome, descricao, imagem, valor, duracao_minutos FROM servicos WHERE usuario_id = ? ORDER BY nome',
            (g.user_id,)
        ).fetchall()
        conn.close()
        
        return jsonify([dict(servico) for servico in servicos])
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/servicos', methods=['POST'])
@login_required
def criar_servico():
    """Criar novo serviço"""
    try:
        data = request.get_json()
        nome = data.get('nome', '').strip()
        
        if not nome:
            return jsonify({'success': False, 'message': 'Nome obrigatório'}), 400
        
        conn = get_db_connection()
        cursor = conn.execute(
            'INSERT INTO servicos (usuario_id, nome, descricao, imagem, valor, duracao_minutos) VALUES (?, ?, ?, ?, ?, ?)',
            (g.user_id, nome, data.get('descricao', ''), data.get('imagem', ''), 
             float(data.get('valor', 0)), int(data.get('duracao_minutos', 60)))
        )
        conn.commit()
        servico_id = cursor.lastrowid
        conn.close()
        
        return jsonify({
            'success': True,
            'message': 'Serviço criado!',
            'servico_id': servico_id
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/servicos/<int:servico_id>', methods=['PUT'])
@login_required
def atualizar_servico(servico_id):
    """Atualizar serviço"""
    try:
        data = request.get_json()
        nome = data.get('nome', '').strip()
        
        if not nome:
            return jsonify({'success': False, 'message': 'Nome obrigatório'}), 400
        
        conn = get_db_connection()
        
        # Verificar se serviço pertence ao usuário
        servico = conn.execute(
            'SELECT id FROM servicos WHERE id = ? AND usuario_id = ?',
            (servico_id, g.user_id)
        ).fetchone()
        
        if not servico:
            conn.close()
            return jsonify({'success': False, 'message': 'Serviço não encontrado'}), 404
        
        # Atualizar
        conn.execute('''
            UPDATE servicos 
            SET nome = ?, descricao = ?, imagem = ?, valor = ?, duracao_minutos = ?
            WHERE id = ? AND usuario_id = ?
        ''', (
            nome, data.get('descricao', ''), data.get('imagem', ''), 
            float(data.get('valor', 0)), int(data.get('duracao_minutos', 60)),
            servico_id, g.user_id
        ))
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Serviço atualizado!'})
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/servicos/<int:servico_id>', methods=['DELETE'])
@login_required
def excluir_servico(servico_id):
    """Excluir serviço"""
    try:
        conn = get_db_connection()
        
        # Verificar se serviço pertence ao usuário
        servico = conn.execute(
            'SELECT id FROM servicos WHERE id = ? AND usuario_id = ?',
            (servico_id, g.user_id)
        ).fetchone()
        
        if not servico:
            conn.close()
            return jsonify({'success': False, 'message': 'Serviço não encontrado'}), 404
        
        # Verificar se há agendamentos associados
        agendamentos = conn.execute(
            'SELECT COUNT(*) FROM agendamentos WHERE servico_id = ? AND usuario_id = ?',
            (servico_id, g.user_id)
        ).fetchone()[0]
        
        if agendamentos > 0:
            conn.close()
            return jsonify({
                'success': False, 
                'message': f'Não é possível excluir. Serviço tem {agendamentos} agendamento(s) associado(s).'
            }), 400
        
        # Excluir
        conn.execute(
            'DELETE FROM servicos WHERE id = ? AND usuario_id = ?',
            (servico_id, g.user_id)
        )
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Serviço excluído!'})
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# =====================
# API - AGENDAMENTOS
# =====================
@app.route('/api/agendamentos', methods=['GET'])
@login_required
def get_agendamentos():
    """Listar agendamentos do usuário"""
    try:
        conn = get_db_connection()
        
        agendamentos = conn.execute('''
            SELECT a.id, a.cliente_id, a.servico_id, a.data_agendamento, 
                   a.hora_agendamento, a.status, a.observacoes,
                   c.nome as cliente_nome, c.telefone as cliente_telefone,
                   s.nome as servico_nome
            FROM agendamentos a
            JOIN clientes c ON a.cliente_id = c.id AND c.usuario_id = ?
            JOIN servicos s ON a.servico_id = s.id AND s.usuario_id = ?
            WHERE a.usuario_id = ?
            ORDER BY a.data_agendamento DESC, a.hora_agendamento DESC
        ''', (g.user_id, g.user_id, g.user_id)).fetchall()
        
        conn.close()
        
        resultado = []
        for ag in agendamentos:
            resultado.append({
                'id': ag['id'],
                'cliente_id': ag['cliente_id'],
                'cliente_nome': ag['cliente_nome'],
                'cliente_telefone': ag['cliente_telefone'],
                'servico_id': ag['servico_id'],
                'servico_nome': ag['servico_nome'],
                'data_agendamento': ag['data_agendamento'],
                'hora_agendamento': ag['hora_agendamento'],
                'status': ag['status'],
                'observacoes': ag['observacoes']
            })
        
        return jsonify(resultado)
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/agendamentos', methods=['POST'])
@login_required
def criar_agendamento():
    """Criar novo agendamento"""
    try:
        data = request.get_json()
        
        # Validações
        required_fields = ['cliente_id', 'servico_id', 'data_agendamento', 'hora_agendamento']
        for field in required_fields:
            if not data.get(field):
                return jsonify({'success': False, 'message': f'Campo {field} é obrigatório'}), 400
        
        # Verificar se cliente e serviço pertencem ao usuário
        conn = get_db_connection()
        
        cliente = conn.execute(
            'SELECT id FROM clientes WHERE id = ? AND usuario_id = ?',
            (data['cliente_id'], g.user_id)
        ).fetchone()
        
        if not cliente:
            conn.close()
            return jsonify({'success': False, 'message': 'Cliente não encontrado'}), 404
        
        servico = conn.execute(
            'SELECT id FROM servicos WHERE id = ? AND usuario_id = ?',
            (data['servico_id'], g.user_id)
        ).fetchone()
        
        if not servico:
            conn.close()
            return jsonify({'success': False, 'message': 'Serviço não encontrado'}), 404
        
        # Verificar conflito de horário
        conflito = conn.execute('''
            SELECT id FROM agendamentos 
            WHERE usuario_id = ? 
            AND data_agendamento = ? 
            AND hora_agendamento = ?
        ''', (g.user_id, data['data_agendamento'], data['hora_agendamento'])).fetchone()
        
        if conflito:
            conn.close()
            return jsonify({'success': False, 'message': 'Já existe um agendamento neste horário'}), 400
        
        # Inserir agendamento
        cursor = conn.execute('''
            INSERT INTO agendamentos 
            (usuario_id, cliente_id, servico_id, data_agendamento, hora_agendamento, status, observacoes)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            g.user_id, data['cliente_id'], data['servico_id'],
            data['data_agendamento'], data['hora_agendamento'],
            data.get('status', 'pendente'), data.get('observacoes', '')
        ))
        
        conn.commit()
        agendamento_id = cursor.lastrowid
        conn.close()
        
        return jsonify({
            'success': True,
            'message': 'Agendamento criado!',
            'agendamento_id': agendamento_id
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/agendamentos/<int:agendamento_id>', methods=['PUT'])
@login_required
def atualizar_agendamento(agendamento_id):
    """Atualizar status do agendamento"""
    try:
        data = request.get_json()
        status = data.get('status', '').strip().lower()
        
        valid_status = ['pendente', 'confirmado', 'realizado', 'cancelado']
        if status not in valid_status:
            return jsonify({'success': False, 'message': 'Status inválido'}), 400
        
        conn = get_db_connection()
        
        # Verificar se agendamento pertence ao usuário
        agendamento = conn.execute(
            'SELECT id FROM agendamentos WHERE id = ? AND usuario_id = ?',
            (agendamento_id, g.user_id)
        ).fetchone()
        
        if not agendamento:
            conn.close()
            return jsonify({'success': False, 'message': 'Agendamento não encontrado'}), 404
        
        # Atualizar
        conn.execute(
            'UPDATE agendamentos SET status = ? WHERE id = ? AND usuario_id = ?',
            (status, agendamento_id, g.user_id)
        )
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Status atualizado!'})
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/agendamentos/<int:agendamento_id>', methods=['DELETE'])
@login_required
def excluir_agendamento(agendamento_id):
    """Excluir agendamento"""
    try:
        conn = get_db_connection()
        
        # Verificar se agendamento pertence ao usuário
        agendamento = conn.execute(
            'SELECT id FROM agendamentos WHERE id = ? AND usuario_id = ?',
            (agendamento_id, g.user_id)
        ).fetchone()
        
        if not agendamento:
            conn.close()
            return jsonify({'success': False, 'message': 'Agendamento não encontrado'}), 404
        
        # Excluir
        conn.execute(
            'DELETE FROM agendamentos WHERE id = ? AND usuario_id = ?',
            (agendamento_id, g.user_id)
        )
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Agendamento excluído!'})
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# =====================
# API - DASHBOARD
# =====================
@app.route('/api/dashboard/estatisticas')
@login_required
def get_estatisticas():
    """Estatísticas do dashboard"""
    try:
        conn = get_db_connection()
        
        hoje = date.today().isoformat()
        
        # Totais
        total_clientes = conn.execute(
            'SELECT COUNT(*) FROM clientes WHERE usuario_id = ?',
            (g.user_id,)
        ).fetchone()[0]
        
        total_servicos = conn.execute(
            'SELECT COUNT(*) FROM servicos WHERE usuario_id = ?',
            (g.user_id,)
        ).fetchone()[0]
        
        agendamentos_hoje = conn.execute(
            'SELECT COUNT(*) FROM agendamentos WHERE usuario_id = ? AND data_agendamento = ?',
            (g.user_id, hoje)
        ).fetchone()[0]
        
        # Status
        status_data = {}
        for status in ['pendente', 'confirmado', 'realizado', 'cancelado']:
            count = conn.execute(
                'SELECT COUNT(*) FROM agendamentos WHERE usuario_id = ? AND status = ?',
                (g.user_id, status)
            ).fetchone()[0]
            status_data[f'agendamentos_{status}'] = count
        
        conn.close()
        
        return jsonify({
            'total_clientes': total_clientes,
            'total_servicos': total_servicos,
            'agendamentos_hoje': agendamentos_hoje,
            **status_data
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/usuario')
@login_required
def get_usuario():
    """Dados do usuário logado"""
    try:
        conn = get_db_connection()
        usuario = conn.execute(
            'SELECT id, nome, email, data_criacao, ultimo_login FROM usuarios WHERE id = ?',
            (g.user_id,)
        ).fetchone()
        conn.close()
        
        if usuario:
            return jsonify(dict(usuario))
        return jsonify({'error': 'Usuário não encontrado'}), 404
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# =====================
# PÁGINA DE LOGIN (INDEX)
# =====================
@app.route('/index')
def login_page():
    if 'usuario_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')

# =====================
# ARQUIVOS ESTÁTICOS
# =====================
@app.route('/static/<path:filename>')
def serve_static(filename):
    return send_from_directory('static', filename)

# =====================
# INICIALIZAÇÃO
# =====================
if __name__ == '__main__':
    print("=" * 70)
    print("🚀 SISTEMA DE AGENDAMENTO - FLASK COM TEMPLATES")
    print("=" * 70)
    print("📁 Estrutura de pastas:")
    print("  📂 templates/    - Suas páginas HTML")
    print("  📂 static/       - CSS, JS, imagens")
    print("  📂 static/css/   - Arquivos CSS")
    print("  📂 static/js/    - Arquivos JavaScript")
    print("=" * 70)
    print("📊 Banco de dados inicializado")
    print("🔒 Sistema seguro com hash de senha")
    print("=" * 70)
    print("📌 Rotas disponíveis:")
    print("  http://localhost:5000/             - Login")
    print("  http://localhost:5000/index        - Login")
    print("  http://localhost:5000/cadastro     - Cadastro")
    print("  http://localhost:5000/dashboard    - Dashboard")
    print("  http://localhost:5000/servicos     - Serviços")
    print("  http://localhost:5000/clientes     - Clientes")
    print("  http://localhost:5000/agendamentos - Agendamentos")
    print("  http://localhost:5000/configuracoes - Configurações")
    print("=" * 70)
    print("✅ Servidor pronto! Acesse: http://localhost:5000")
    print("=" * 70)
    
    # Verificar estrutura de pastas
    if not os.path.exists('templates'):
        print("⚠️  ATENÇÃO: Pasta 'templates' não encontrada!")
        print("   Certifique-se que seus arquivos HTML estão em templates/")
        os.makedirs('templates')
    
    if not os.path.exists('static'):
        os.makedirs('static')
    
    app.run(debug=True, host='0.0.0.0', port=5000)