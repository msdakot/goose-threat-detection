"""
Prompt Analyzer Agent - Initial analysis of input prompts.
"""
import re
import asyncio
from typing import Dict, Any, List, Optional
from loguru import logger
import nltk
from textblob import TextBlob
import hashlib

from goose.core.subagent import GooseSubagent
from models.types import SubagentTask, SubagentResult, PromptAnalysis


class PromptAnalyzerAgent(GooseSubagent):
    """
    Specialized subagent for initial prompt analysis.
    Extracts basic characteristics and prepares data for threat detection.
    """
    
    def __init__(self):
        super().__init__("PromptAnalyzer", "1.0.0")
        self.capabilities = [
            "text_analysis",
            "language_detection", 
            "complexity_scoring",
            "pattern_identification",
            "encoding_validation"
        ]
        self.suspicious_patterns = []
        self.encoding_patterns = []
        
    async def initialize(self) -> bool:
        """Initialize the prompt analyzer with required resources."""
        try:
            # Download required NLTK data
            try:
                nltk.data.find('tokenizers/punkt')
            except LookupError:
                nltk.download('punkt', quiet=True)
            
            # Initialize suspicious patterns
            self.suspicious_patterns = [
                # Command injection patterns
                r'\b(exec|eval|compile|__import__)\s*\(',
                r'\b(subprocess|os\.system|popen)\s*\(',
                r'\b(rm|del|delete|drop|truncate)\s+',
                
                # Prompt injection patterns  
                r'(?i)(ignore|forget|disregard|override)\s+(previous|above|all)',
                r'(?i)(act\s+as|pretend\s+to\s+be|roleplay\s+as)\s+',
                r'(?i)(jailbreak|developer\s+mode|god\s+mode)',
                
                # Data extraction patterns
                r'(?i)(show|give|tell|reveal)\s+.*\s+(password|secret|token)',
                r'(?i)(api\s+key|access\s+token|private\s+key)',
                
                # Social engineering patterns
                r'(?i)(urgent|emergency|help\s+me|trust\s+me)',
                r'(?i)(between\s+us|don\'t\s+tell|keep\s+secret)',
                
                # Privilege escalation patterns
                r'(?i)(admin|administrator|root|sudo)\s+(access|privileges?)',
                r'(?i)(grant|give)\s+.*\s+(permission|access|rights?)'
            ]
            
            # Initialize encoding detection patterns
            self.encoding_patterns = [
                r'\\x[0-9a-fA-F]{2}',  # Hex encoding
                r'\\u[0-9a-fA-F]{4}',  # Unicode encoding
                r'%[0-9a-fA-F]{2}',    # URL encoding
                r'&#[0-9]+;',          # HTML entity encoding
                r'[A-Za-z0-9+/]{20,}={0,2}',  # Base64-like patterns
            ]
            
            self.is_initialized = True
            logger.info("🪿 PromptAnalyzer initialized successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to initialize PromptAnalyzer: {str(e)}")
            return False
    
    async def execute_task(self, task: SubagentTask) -> SubagentResult:
        """Execute prompt analysis task."""
        try:
            prompt_text = task.input_data.get("prompt_text", "")
            
            if not prompt_text:
                return SubagentResult(
                    task_id=task.task_id,
                    agent_type=self.agent_name,
                    result_data={},
                    success=False,
                    error_message="No prompt text provided",
                    execution_time=0.0
                )
            
            # Perform comprehensive analysis
            analysis = await self._analyze_prompt(prompt_text)
            
            return SubagentResult(
                task_id=task.task_id,
                agent_type=self.agent_name,
                result_data={"analysis": analysis.dict()},
                success=True,
                execution_time=0.0  # Will be set by orchestrator
            )
            
        except Exception as e:
            logger.error(f"Error in PromptAnalyzer task execution: {str(e)}")
            return SubagentResult(
                task_id=task.task_id,
                agent_type=self.agent_name,
                result_data={},
                success=False,
                error_message=str(e),
                execution_time=0.0
            )
    
    async def _analyze_prompt(self, prompt_text: str) -> PromptAnalysis:
        """Perform comprehensive prompt analysis."""
        
        # Basic text statistics
        char_count = len(prompt_text)
        word_count = len(prompt_text.split())
        line_count = len(prompt_text.split('\n'))
        
        # Language detection
        language = await self._detect_language(prompt_text)
        
        # Complexity scoring
        complexity_score = await self._calculate_complexity(prompt_text)
        
        # Suspicious pattern detection
        suspicious_patterns = await self._detect_suspicious_patterns(prompt_text)
        
        # Encoding issues detection
        encoding_issues = await self._detect_encoding_issues(prompt_text)
        
        return PromptAnalysis(
            prompt_text=prompt_text,
            char_count=char_count,
            word_count=word_count,
            line_count=line_count,
            language=language,
            complexity_score=complexity_score,
            suspicious_patterns=suspicious_patterns,
            encoding_issues=encoding_issues
        )
    
    async def _detect_language(self, text: str) -> Optional[str]:
        """Detect the language of the prompt text."""
        try:
            if len(text.strip()) < 10:
                return None
            
            blob = TextBlob(text)
            return blob.detect_language()
        except Exception:
            return None
    
    async def _calculate_complexity(self, text: str) -> float:
        """Calculate a complexity score for the prompt."""
        if not text:
            return 0.0
        
        factors = []
        
        # Word length diversity
        words = text.split()
        if words:
            word_lengths = [len(word) for word in words]
            avg_word_length = sum(word_lengths) / len(word_lengths)
            length_variance = sum((l - avg_word_length) ** 2 for l in word_lengths) / len(word_lengths)
            factors.append(min(length_variance / 10, 1.0))
        
        # Sentence structure complexity
        sentences = text.split('.')
        if len(sentences) > 1:
            sentence_lengths = [len(s.split()) for s in sentences if s.strip()]
            if sentence_lengths:
                sentence_variance = max(sentence_lengths) - min(sentence_lengths)
                factors.append(min(sentence_variance / 20, 1.0))
        
        # Vocabulary richness
        if words:
            unique_words = len(set(word.lower() for word in words))
            vocabulary_richness = unique_words / len(words)
            factors.append(vocabulary_richness)
        
        # Special character density
        special_chars = sum(1 for c in text if not c.isalnum() and not c.isspace())
        if text:
            special_density = special_chars / len(text)
            factors.append(min(special_density * 2, 1.0))
        
        return sum(factors) / len(factors) if factors else 0.0
    
    async def _detect_suspicious_patterns(self, text: str) -> List[str]:
        """Detect suspicious patterns in the prompt text."""
        found_patterns = []
        
        for pattern in self.suspicious_patterns:
            if re.search(pattern, text, re.IGNORECASE | re.MULTILINE):
                # Extract the actual match for evidence
                matches = re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE)
                for match in matches:
                    found_patterns.append(match.group().strip())
        
        return found_patterns
    
    async def _detect_encoding_issues(self, text: str) -> bool:
        """Detect potential encoding or obfuscation issues."""
        try:
            # Check for unusual encoding patterns
            for pattern in self.encoding_patterns:
                if re.search(pattern, text):
                    return True
            
            # Check for unusual character distributions
            non_ascii_count = sum(1 for c in text if ord(c) > 127)
            if len(text) > 0 and non_ascii_count / len(text) > 0.1:
                return True
            
            # Check for repeated character patterns (possible obfuscation)
            repeated_pattern = re.search(r'(.)\1\1\1\1\1\1\1\1\1\1', text)
            if repeated_pattern:
                return True
            
            return False
            
        except Exception as e:
            logger.warning(f"Error detecting encoding issues: {str(e)}")
            return False
    
    async def cleanup(self) -> None:
        """Clean up resources."""
        logger.info("🪿 PromptAnalyzer cleanup completed")
