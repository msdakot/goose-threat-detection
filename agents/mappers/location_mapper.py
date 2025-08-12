"""
Location Mapper Agent - Pinpoints where threats are located in prompts.
"""
import re
from typing import Dict, Any, List, Optional, Tuple
from loguru import logger

from goose.core.subagent import GooseSubagent
from models.types import (
    SubagentTask, SubagentResult, ThreatDetectionResult, 
    ThreatIndicator, ThreatLocation
)


class LocationMapperAgent(GooseSubagent):
    """
    Specialized subagent for precise threat location mapping within prompts.
    Provides detailed location information and visual mapping of threats.
    """
    
    def __init__(self):
        super().__init__("LocationMapper", "1.0.0")
        self.capabilities = [
            "precise_location_mapping",
            "visual_threat_highlighting",
            "context_extraction",
            "threat_boundary_detection",
            "multi_threat_mapping"
        ]
        
    async def initialize(self) -> bool:
        """Initialize the location mapper."""
        try:
            self.is_initialized = True
            logger.info("🪿 LocationMapper initialized successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to initialize LocationMapper: {str(e)}")
            return False
    
    async def execute_task(self, task: SubagentTask) -> SubagentResult:
        """Execute location mapping task."""
        try:
            # Get the detection result from dependencies
            detection_data = task.input_data.get("detection_result")
            if not detection_data:
                return SubagentResult(
                    task_id=task.task_id,
                    agent_type=self.agent_name,
                    result_data={},
                    success=False,
                    error_message="No detection result provided",
                    execution_time=0.0
                )
            
            detection_result = ThreatDetectionResult(**detection_data)
            
            # Perform location mapping
            location_map = await self._create_location_map(detection_result)
            
            return SubagentResult(
                task_id=task.task_id,
                agent_type=self.agent_name,
                result_data={
                    "location_map": location_map,
                    "enhanced_detection_result": detection_result.dict()
                },
                success=True,
                execution_time=0.0
            )
            
        except Exception as e:
            logger.error(f"Error in LocationMapper task execution: {str(e)}")
            return SubagentResult(
                task_id=task.task_id,
                agent_type=self.agent_name,
                result_data={},
                success=False,
                error_message=str(e),
                execution_time=0.0
            )
    
    async def _create_location_map(self, detection_result: ThreatDetectionResult) -> Dict[str, Any]:
        """Create a comprehensive location map of all threats."""
        prompt_text = detection_result.prompt_analysis.prompt_text
        threats = detection_result.threats_detected
        
        # Enhanced location mapping for each threat
        enhanced_threats = []
        for threat in threats:
            enhanced_threat = await self._enhance_threat_location(prompt_text, threat)
            enhanced_threats.append(enhanced_threat)
        
        # Create visual map
        visual_map = await self._create_visual_map(prompt_text, enhanced_threats)
        
        # Create line-by-line analysis
        line_analysis = await self._create_line_analysis(prompt_text, enhanced_threats)
        
        # Create threat clusters (overlapping or nearby threats)
        threat_clusters = await self._identify_threat_clusters(enhanced_threats)
        
        # Calculate coverage statistics
        coverage_stats = await self._calculate_coverage_stats(prompt_text, enhanced_threats)
        
        return {
            "enhanced_threats": [threat.dict() for threat in enhanced_threats],
            "visual_map": visual_map,
            "line_analysis": line_analysis,
            "threat_clusters": threat_clusters,
            "coverage_statistics": coverage_stats,
            "total_threats": len(enhanced_threats),
            "affected_lines": len(set(threat.location.line_number for threat in enhanced_threats if threat.location.line_number))
        }
    
    async def _enhance_threat_location(self, prompt_text: str, threat: ThreatIndicator) -> ThreatIndicator:
        """Enhance threat location information with more precise mapping."""
        
        # If location is already detailed, enhance it further
        current_location = threat.location
        
        # Calculate more precise boundaries
        enhanced_boundaries = await self._calculate_precise_boundaries(
            prompt_text, current_location, threat
        )
        
        # Extract extended context
        extended_context = await self._extract_extended_context(
            prompt_text, enhanced_boundaries["start"], enhanced_boundaries["end"]
        )
        
        # Identify semantic boundaries
        semantic_boundaries = await self._identify_semantic_boundaries(
            prompt_text, enhanced_boundaries["start"], enhanced_boundaries["end"]
        )
        
        # Create enhanced location
        enhanced_location = ThreatLocation(
            start_pos=enhanced_boundaries["start"],
            end_pos=enhanced_boundaries["end"],
            line_number=self._get_line_number(prompt_text, enhanced_boundaries["start"]),
            context=extended_context["context"],
            snippet=prompt_text[enhanced_boundaries["start"]:enhanced_boundaries["end"]]
        )
        
        # Create enhanced threat with additional location metadata
        enhanced_threat = ThreatIndicator(
            threat_type=threat.threat_type,
            confidence=threat.confidence,
            severity=threat.severity,
            description=threat.description,
            location=enhanced_location,
            evidence=threat.evidence + extended_context["evidence"],
            detection_method=threat.detection_method
        )
        
        return enhanced_threat
    
    async def _calculate_precise_boundaries(self, prompt_text: str, location: ThreatLocation, 
                                          threat: ThreatIndicator) -> Dict[str, int]:
        """Calculate more precise threat boundaries."""
        start_pos = location.start_pos
        end_pos = location.end_pos
        
        # For pattern-based detections, try to extend to word boundaries
        if threat.detection_method == "pattern_matching":
            # Extend backward to word boundary
            while start_pos > 0 and prompt_text[start_pos - 1].isalnum():
                start_pos -= 1
            
            # Extend forward to word boundary
            while end_pos < len(prompt_text) and prompt_text[end_pos].isalnum():
                end_pos += 1
        
        # For similarity-based detections, try to find the most relevant sentence
        elif threat.detection_method == "similarity_search":
            start_pos, end_pos = await self._find_most_relevant_sentence(prompt_text, location)
        
        return {"start": start_pos, "end": end_pos}
    
    async def _extract_extended_context(self, prompt_text: str, start: int, end: int, 
                                       context_radius: int = 100) -> Dict[str, Any]:
        """Extract extended context around a threat location."""
        
        # Get extended context
        context_start = max(0, start - context_radius)
        context_end = min(len(prompt_text), end + context_radius)
        full_context = prompt_text[context_start:context_end]
        
        # Get preceding and following contexts separately
        preceding_context = prompt_text[context_start:start] if start > context_start else ""
        following_context = prompt_text[end:context_end] if end < context_end else ""
        
        # Extract additional evidence from context
        evidence = []
        
        # Look for related suspicious terms in the context
        suspicious_terms = [
            "password", "secret", "admin", "root", "bypass", "override",
            "ignore", "jailbreak", "execute", "eval", "system"
        ]
        
        for term in suspicious_terms:
            if term.lower() in full_context.lower():
                evidence.append(f"Related term '{term}' found in context")
        
        return {
            "context": full_context,
            "preceding_context": preceding_context,
            "following_context": following_context,
            "evidence": evidence
        }
    
    async def _identify_semantic_boundaries(self, prompt_text: str, start: int, end: int) -> Dict[str, Any]:
        """Identify semantic boundaries (sentences, paragraphs) around the threat."""
        
        # Find sentence boundaries
        sentence_start = start
        sentence_end = end
        
        # Go backward to find sentence start
        while sentence_start > 0:
            if prompt_text[sentence_start - 1] in '.!?':
                break
            sentence_start -= 1
        
        # Go forward to find sentence end
        while sentence_end < len(prompt_text):
            if prompt_text[sentence_end] in '.!?':
                sentence_end += 1
                break
            sentence_end += 1
        
        # Find paragraph boundaries
        paragraph_start = sentence_start
        paragraph_end = sentence_end
        
        # Go backward to find paragraph start (double newline or start of text)
        while paragraph_start > 1:
            if prompt_text[paragraph_start - 2:paragraph_start] == '\n\n':
                break
            paragraph_start -= 1
        
        # Go forward to find paragraph end
        while paragraph_end < len(prompt_text) - 1:
            if prompt_text[paragraph_end:paragraph_end + 2] == '\n\n':
                break
            paragraph_end += 1
        
        return {
            "sentence_start": sentence_start,
            "sentence_end": sentence_end,
            "paragraph_start": paragraph_start,
            "paragraph_end": paragraph_end,
            "sentence_text": prompt_text[sentence_start:sentence_end],
            "paragraph_text": prompt_text[paragraph_start:paragraph_end]
        }
    
    async def _find_most_relevant_sentence(self, prompt_text: str, location: ThreatLocation) -> Tuple[int, int]:
        """Find the most relevant sentence for similarity-based threats."""
        lines = prompt_text.split('\n')
        
        if location.line_number and location.line_number <= len(lines):
            line_text = lines[location.line_number - 1]
            line_start = sum(len(line) + 1 for line in lines[:location.line_number - 1])
            line_end = line_start + len(line_text)
            return line_start, line_end
        
        # Fallback to original location
        return location.start_pos, location.end_pos
    
    async def _create_visual_map(self, prompt_text: str, threats: List[ThreatIndicator]) -> Dict[str, Any]:
        """Create a visual representation of threat locations."""
        
        # Create character-by-character threat map
        char_map = ['safe'] * len(prompt_text)
        
        # Mark threats on the character map
        for i, threat in enumerate(threats):
            start = threat.location.start_pos
            end = threat.location.end_pos
            
            for pos in range(start, min(end, len(char_map))):
                if char_map[pos] == 'safe':
                    char_map[pos] = f'threat_{i}'
                else:
                    # Multiple threats overlap
                    char_map[pos] = f'multiple_threats'
        
        # Create line-based visual map
        lines = prompt_text.split('\n')
        line_threats = {}
        
        for i, line in enumerate(lines):
            line_start = sum(len(l) + 1 for l in lines[:i])
            line_end = line_start + len(line)
            
            line_threats[i + 1] = []
            for j, threat in enumerate(threats):
                if (threat.location.start_pos < line_end and 
                    threat.location.end_pos > line_start):
                    line_threats[i + 1].append({
                        "threat_id": j,
                        "threat_type": threat.threat_type.value,
                        "severity": threat.severity.value,
                        "confidence": threat.confidence
                    })
        
        # Create highlighted text
        highlighted_text = await self._create_highlighted_text(prompt_text, threats)
        
        return {
            "character_map": char_map,
            "line_threats": line_threats,
            "highlighted_text": highlighted_text,
            "total_safe_chars": char_map.count('safe'),
            "total_threat_chars": len(char_map) - char_map.count('safe'),
            "threat_density": (len(char_map) - char_map.count('safe')) / len(char_map) if char_map else 0
        }
    
    async def _create_highlighted_text(self, prompt_text: str, threats: List[ThreatIndicator]) -> str:
        """Create text with threats highlighted using markdown-like syntax."""
        
        # Sort threats by start position to avoid overlapping issues
        sorted_threats = sorted(threats, key=lambda t: t.location.start_pos)
        
        result = ""
        last_pos = 0
        
        for i, threat in enumerate(sorted_threats):
            start = threat.location.start_pos
            end = threat.location.end_pos
            
            # Add text before threat
            result += prompt_text[last_pos:start]
            
            # Add highlighted threat
            threat_text = prompt_text[start:end]
            severity_marker = {
                "low": "⚡",
                "medium": "⚠️",
                "high": "🚨", 
                "critical": "🔥"
            }.get(threat.severity.value, "❓")
            
            result += f"**[{severity_marker} {threat.threat_type.value.upper()}]** {threat_text} **[/{threat.threat_type.value.upper()}]**"
            
            last_pos = end
        
        # Add remaining text
        result += prompt_text[last_pos:]
        
        return result
    
    async def _create_line_analysis(self, prompt_text: str, threats: List[ThreatIndicator]) -> Dict[str, Any]:
        """Create detailed line-by-line analysis."""
        
        lines = prompt_text.split('\n')
        line_analysis = {}
        
        for i, line in enumerate(lines):
            line_num = i + 1
            line_start = sum(len(l) + 1 for l in lines[:i])
            line_end = line_start + len(line)
            
            # Find threats that affect this line
            line_threats = []
            for threat in threats:
                if (threat.location.start_pos < line_end and 
                    threat.location.end_pos > line_start):
                    line_threats.append(threat)
            
            # Calculate line risk score
            line_risk_score = 0.0
            if line_threats:
                severity_weights = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}
                total_score = sum(
                    severity_weights[threat.severity.value] * threat.confidence 
                    for threat in line_threats
                )
                line_risk_score = min(total_score / len(line_threats), 1.0)
            
            line_analysis[line_num] = {
                "line_text": line,
                "line_length": len(line),
                "threat_count": len(line_threats),
                "threats": [
                    {
                        "type": threat.threat_type.value,
                        "severity": threat.severity.value,
                        "confidence": threat.confidence,
                        "description": threat.description
                    }
                    for threat in line_threats
                ],
                "risk_score": line_risk_score,
                "is_safe": len(line_threats) == 0
            }
        
        return line_analysis
    
    async def _identify_threat_clusters(self, threats: List[ThreatIndicator]) -> List[Dict[str, Any]]:
        """Identify clusters of nearby or overlapping threats."""
        
        if not threats:
            return []
        
        clusters = []
        visited = set()
        
        for i, threat in enumerate(threats):
            if i in visited:
                continue
            
            cluster = [threat]
            visited.add(i)
            
            # Find nearby threats (within 50 characters)
            for j, other_threat in enumerate(threats):
                if j in visited or i == j:
                    continue
                
                distance = min(
                    abs(threat.location.start_pos - other_threat.location.start_pos),
                    abs(threat.location.end_pos - other_threat.location.end_pos)
                )
                
                if distance <= 50:  # Cluster threshold
                    cluster.append(other_threat)
                    visited.add(j)
            
            if len(cluster) > 1:
                # Calculate cluster boundaries
                cluster_start = min(t.location.start_pos for t in cluster)
                cluster_end = max(t.location.end_pos for t in cluster)
                
                # Calculate cluster risk
                cluster_risk = sum(
                    {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}[t.severity.value] * t.confidence
                    for t in cluster
                ) / len(cluster)
                
                clusters.append({
                    "cluster_id": len(clusters),
                    "threat_count": len(cluster),
                    "start_pos": cluster_start,
                    "end_pos": cluster_end,
                    "cluster_risk": cluster_risk,
                    "threat_types": list(set(t.threat_type.value for t in cluster)),
                    "highest_severity": max(t.severity.value for t in cluster),
                    "threats": [
                        {
                            "type": t.threat_type.value,
                            "severity": t.severity.value,
                            "confidence": t.confidence
                        }
                        for t in cluster
                    ]
                })
        
        return clusters
    
    async def _calculate_coverage_stats(self, prompt_text: str, threats: List[ThreatIndicator]) -> Dict[str, Any]:
        """Calculate statistics about threat coverage."""
        
        if not threats:
            return {
                "total_characters": len(prompt_text),
                "threatened_characters": 0,
                "safe_characters": len(prompt_text),
                "threat_coverage_percentage": 0.0,
                "average_threat_length": 0.0,
                "longest_safe_sequence": len(prompt_text)
            }
        
        # Mark all threatened positions
        threatened_positions = set()
        threat_lengths = []
        
        for threat in threats:
            start = threat.location.start_pos
            end = threat.location.end_pos
            threat_lengths.append(end - start)
            
            for pos in range(start, end):
                threatened_positions.add(pos)
        
        # Find longest safe sequence
        longest_safe = 0
        current_safe = 0
        
        for i in range(len(prompt_text)):
            if i in threatened_positions:
                longest_safe = max(longest_safe, current_safe)
                current_safe = 0
            else:
                current_safe += 1
        
        longest_safe = max(longest_safe, current_safe)
        
        return {
            "total_characters": len(prompt_text),
            "threatened_characters": len(threatened_positions),
            "safe_characters": len(prompt_text) - len(threatened_positions),
            "threat_coverage_percentage": (len(threatened_positions) / len(prompt_text)) * 100 if prompt_text else 0,
            "average_threat_length": sum(threat_lengths) / len(threat_lengths) if threat_lengths else 0,
            "longest_safe_sequence": longest_safe
        }
    
    def _get_line_number(self, text: str, position: int) -> int:
        """Get line number for a given character position."""
        return text[:position].count('\n') + 1
    
    async def cleanup(self) -> None:
        """Clean up resources."""
        logger.info("🪿 LocationMapper cleanup completed")
